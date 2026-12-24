package org.kysecurity.messages.core.calls

import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.RetryDelay
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** A suspended organization: the server closes the live socket with 1013, then refuses the next one. */
class CallSocketOrgSuspendedTest {

    @Test
    fun aSocketClosedWith1013ReconnectsAndTheRefusalOnlyPauses() {
        val rejections = LinkedBlockingQueue<VerifiedAuthRejection>()
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            val connections = LinkedBlockingQueue<Int>()
            thread(isDaemon = true) {
                runCatching {
                    server.accept().use { socket ->
                        connections += 1
                        socket.upgradeThenCloseWith(1013)
                    }
                    while (true) server.accept().use { socket ->
                        connections += 1
                        socket.refuseOrgNotActive()
                    }
                }
            }
            val spread = AtomicInteger()
            val socket = CallSocket(
                client = OkHttpClient(),
                origin = "http://127.0.0.1:${server.localPort}",
                sessionToken = "test-token",
                allowLoopbackHttp = true,
                onEvent = {},
                onAuthRejected = { rejections += it },
                reconnectDelay = RetryDelay(firstMs = 1_000L, capMs = 15_000L) {
                    spread.incrementAndGet()
                    0.0
                },
            )
            try {
                socket.connect()
                val rejection = rejections.poll(20, TimeUnit.SECONDS)
                assertEquals(
                    ClassifiedAuthResponse.Pause(AuthResponseClassifier.ORG_NOT_ACTIVE),
                    rejection?.classification,
                )
                assertEquals("the closed socket, then one reconnect", 2, connections.size)
                assertEquals("the wait is spread", 1, spread.get())
                assertNull("the refused socket does not keep trying", rejections.poll(3, TimeUnit.SECONDS))
                assertEquals(2, connections.size)
            } finally {
                socket.close()
            }
        }
    }

    private fun Socket.readHeaders(): Map<String, String> {
        val reader = getInputStream().bufferedReader(Charsets.ISO_8859_1)
        return generateSequence { reader.readLine()?.takeIf(String::isNotEmpty) }
            .filter { ':' in it }
            .associate { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
    }

    private fun Socket.upgradeThenCloseWith(code: Int, reason: String = "", frame: String? = null) {
        val key = readHeaders().getValue("sec-websocket-key")
        val accept = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()),
        )
        val head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
            "Sec-WebSocket-Accept: $accept\r\n\r\n"
        val text = frame?.toByteArray()?.let { byteArrayOf(0x81.toByte(), it.size.toByte()) + it } ?: ByteArray(0)
        val why = reason.toByteArray()
        getOutputStream().write(
            head.toByteArray() + text +
                byteArrayOf(0x88.toByte(), (2 + why.size).toByte(), (code shr 8).toByte(), code.toByte()) + why,
        )
        getOutputStream().flush()
        soTimeout = 5_000
        runCatching { while (getInputStream().read() >= 0) Unit } // The client's own close, then end of stream.
    }

    private fun Socket.refuseOrgNotActive() {
        readHeaders()
        val body = """{"code":"org_not_active","error":"Organization is suspended or inactive"}"""
        val head = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n" +
            "Connection: close\r\n\r\n"
        getOutputStream().write((head + body).toByteArray())
        getOutputStream().flush()
    }

    /** What the app hears of one closed socket: the events, then whether it asked about its session. */
    private fun heardOf(code: Int, reason: String, frame: String? = null): Pair<List<CallWireEvent>, Int> {
        val events = LinkedBlockingQueue<CallWireEvent>()
        val checks = AtomicInteger()
        val reconnecting = CountDownLatch(1)
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            thread(isDaemon = true) { runCatching { server.accept().use { it.upgradeThenCloseWith(code, reason, frame) } } }
            val socket = CallSocket(
                client = OkHttpClient(), origin = "http://127.0.0.1:${server.localPort}", sessionToken = "test-token",
                allowLoopbackHttp = true, onEvent = { events += it }, onSessionCheckRequested = { checks.incrementAndGet() },
                onStatus = { if (it == CallSocketStatus.RECONNECTING) reconnecting.countDown() },
                reconnectDelay = RetryDelay(firstMs = 60_000L, capMs = 60_000L),
            )
            try {
                socket.connect()
                assertTrue("it connects again", reconnecting.await(20, TimeUnit.SECONDS))
            } finally {
                socket.close()
            }
        }
        return events.toList() to checks.get()
    }

    @Test
    fun theServerSaysOnceThatItCannotServeTheSession() {
        val once = listOf(CallWireEvent.Unavailable) to 0
        assertEquals("the frame was lost", once, heardOf(1013, "unavailable"))
        assertEquals("the frame, then a lost connection", once, heardOf(1001, "", """{"t":"unavailable"}"""))
        assertEquals("the frame, then its close", once, heardOf(1013, "unavailable", """{"t":"unavailable"}"""))
    }

    @Test
    fun anOverloadedSocketOnlyReconnects() {
        assertEquals(emptyList<CallWireEvent>() to 0, heardOf(1013, ""))
        assertEquals(emptyList<CallWireEvent>() to 0, heardOf(1013, "slow"))
        assertEquals(emptyList<CallWireEvent>() to 0, heardOf(1001, "unavailable"))
    }

    @Test
    fun anExpiredSessionEndsTheCallAndIsAskedAbout() {
        val ended = listOf(CallWireEvent.AuthRevoked) to 1
        assertEquals(ended, heardOf(1008, "session expired"))
        assertEquals("said and closed", ended, heardOf(1008, "session revoked", """{"t":"auth.revoked"}"""))
    }
}

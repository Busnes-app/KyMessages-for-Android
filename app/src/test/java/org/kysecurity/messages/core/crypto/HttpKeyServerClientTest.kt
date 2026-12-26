package org.kysecurity.messages.core.crypto

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import java.net.InetSocketAddress

class HttpKeyServerClientTest {
    private var asked = ""

    private fun claim(status: Int, body: String) = ask("claim", status, body) { it.claimKeys(listOf("u" to "d")) }

    private fun <T> ask(path: String, status: Int, body: String, request: (HttpKeyServerClient) -> T): Result<T> {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/keys/$path") { ex ->
            asked = ex.requestBody.readBytes().decodeToString()
            val bytes = body.toByteArray()
            ex.sendResponseHeaders(status, bytes.size.toLong().takeIf { it > 0 } ?: -1)
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
        return try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            runCatching { request(HttpKeyServerClient(api, "http://127.0.0.1:${server.address.port}", "tok")) }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun whatTheServerGetsBackIsMarkedAsKept() {
        ask("devices/list", 200, """{"epoch":7}""") { it.putKeptDeviceList(2L, 7L, listOf("a", "b"), "sig") }.getOrThrow()
        val list = JSONObject(asked)
        assertEquals(setOf("version", "expected_epoch", "epoch", "device_ids", "signature", "kept"), list.keys().asSequence().toSet())
        assertEquals(listOf(2L, 0L, 7L), listOf("version", "expected_epoch", "epoch").map(list::getLong))
        assertTrue(list.getBoolean("kept"))

        ask("pins", 200, """{"counter":9}""") { it.putKeptPins(2L, 4L, 9L, "sealed", "sig") }.getOrThrow()
        val pins = JSONObject(asked)
        assertEquals(setOf("version", "expected_counter", "counter", "sealed", "signature"), pins.keys().asSequence().toSet())
        assertEquals(listOf(2L, 4L, 9L), listOf("version", "expected_counter", "counter").map(pins::getLong))
    }

    @Test
    fun onlyAnAnswerWithAListSaysThatADeviceHasNoKey() {
        assertEquals(emptyList<ClaimedOneTimeKey>(), claim(200, """{"keys":[]}""").getOrThrow())
        for ((status, body) in listOf(200 to "", 200 to "{}", 200 to """{"keys":null}""", 200 to "<html>", 500 to "{}")) {
            assertTrue("$status $body must fail the claim", claim(status, body).isFailure)
        }
    }

    @Test
    fun aBackupAnswerCountsOnlyIfItNamesEveryKeyOnce() {
        val key = BackupEntryPayload("rm_1", "sender", "session", 0L, "sealed")
        fun put(body: String) = ask("backup", 200, body) { it.putBackup(1L, 0L, List(3) { key }, "sig") }

        assertEquals(listOf(2), put("""{"stored":1,"kept":1,"full":true,"refused":[2]}""").getOrThrow().refused)
        assertEquals(3, put("""{"stored":3,"kept":0,"full":false,"refused":[]}""").getOrThrow().stored)
        for (body in listOf(
            "", "{}", """{"stored":3,"kept":0}""", """{"stored":3,"kept":0,"refused":null}""",
            """{"stored":2,"kept":0,"refused":[]}""", """{"stored":3,"kept":0,"refused":[0]}""",
            """{"stored":1,"kept":0,"refused":[1,1]}""", """{"stored":2,"kept":0,"refused":[3]}""",
            """{"stored":2,"kept":0,"refused":[-1]}""", """{"stored":2,"kept":0,"refused":["0"]}""",
            """{"stored":4,"kept":-1,"refused":[]}""", """{"stored":"3","kept":0,"refused":[]}""",
        )) {
            assertTrue("$body must fail the upload", put(body).isFailure)
        }
    }
}

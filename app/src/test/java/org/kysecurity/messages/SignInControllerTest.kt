package org.kysecurity.messages

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList

class SignInControllerTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/devices/pair/verify") { ex ->
            val body = """{"paired":true,"session_token":"tok-pair-1","device_name":"TestPhone"}""".toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/me") { ex ->
            val body = JSONObject()
                .put("authenticated", true)
                .put("user", JSONObject().put("id", "u-1").put("username", "alice").put("display_name", "Alice").put("role", "user"))
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/logout") { ex ->
            val body = """{"logged_out":true}""".toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        scope.cancel()
        server.stop(0)
    }

    @Test
    fun persistsPairedSessionBeforePublishingToUiAndClearsOnSignOut() {
        val events = CopyOnWriteArrayList<String>()
        var persisted: StoredAccount? = null
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = {
                persisted = it
                events.add("saved")
            },
            clearSession = {
                persisted = null
                events.add("cleared")
            },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        val secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
        controller.pairDevice(PairPayload(origin = origin, secret = secret), deviceName = "TestPhone")

        assertEquals(listOf("saved"), events)
        val active = controller.account.value
        assertNotNull(active)
        assertEquals(AuthMode.PAIRED_DEVICE, active!!.authMode)
        assertEquals("tok-pair-1", active.sessionToken)
        assertEquals("Alice", active.displayName)
        assertEquals(active, persisted)

        controller.signOut()
        assertNull(controller.account.value)
        assertNull(persisted)
        assertTrue(events.contains("cleared"))
    }
}

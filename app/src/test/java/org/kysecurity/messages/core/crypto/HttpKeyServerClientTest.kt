package org.kysecurity.messages.core.crypto

import com.sun.net.httpserver.HttpServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import java.net.InetSocketAddress

class HttpKeyServerClientTest {
    private fun claim(status: Int, body: String): Result<List<ClaimedOneTimeKey>> {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/keys/claim") { ex ->
            ex.requestBody.readBytes()
            val bytes = body.toByteArray()
            ex.sendResponseHeaders(status, bytes.size.toLong().takeIf { it > 0 } ?: -1)
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
        return try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            runCatching {
                HttpKeyServerClient(api, "http://127.0.0.1:${server.address.port}", "tok").claimKeys(listOf("u" to "d"))
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun onlyAnAnswerWithAListSaysThatADeviceHasNoKey() {
        assertEquals(emptyList<ClaimedOneTimeKey>(), claim(200, """{"keys":[]}""").getOrThrow())
        for ((status, body) in listOf(200 to "", 200 to "{}", 200 to """{"keys":null}""", 200 to "<html>", 500 to "{}")) {
            assertTrue("$status $body must fail the claim", claim(status, body).isFailure)
        }
    }
}

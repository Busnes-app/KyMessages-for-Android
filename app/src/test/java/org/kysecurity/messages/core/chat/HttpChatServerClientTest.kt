package org.kysecurity.messages.core.chat

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicReference

class HttpChatServerClientTest {
    @Test
    fun markReadSendsTheFieldTheServerReads() {
        val seen = AtomicReference<String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/rooms/room-1/read") { ex ->
            seen.set("${ex.requestMethod} ${ex.requestBody.readBytes().toString(Charsets.UTF_8)}")
            val reply = """{"room_id":"room-1","last_read_seq":7}""".toByteArray()
            ex.sendResponseHeaders(200, reply.size.toLong())
            ex.responseBody.use { it.write(reply) }
        }
        server.start()
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            HttpChatServerClient(api, "http://127.0.0.1:${server.address.port}", "token").markRead("room-1", 7L)
        } finally {
            server.stop(0)
        }
        val (method, body) = seen.get().split(" ", limit = 2)
        assertEquals("POST", method)
        // KyMessages-Native's readCursorRequest reads "seq"; it treats any other name as 0.
        val json = JSONObject(body)
        assertEquals(setOf("seq"), json.keys().asSequence().toSet())
        assertEquals(7L, json.getLong("seq"))
    }
}

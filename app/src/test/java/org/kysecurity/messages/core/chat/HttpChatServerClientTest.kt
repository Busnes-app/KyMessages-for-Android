package org.kysecurity.messages.core.chat

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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

    @Test
    fun anEditNamesTheVersionItWasMadeFrom() {
        // The JDK's HttpURLConnection has no PATCH, so only what is sent is checked here.
        val json = JSONObject(editRequest("sealed", 0L))
        assertEquals(setOf("encoding", "body", "expected_edited_at"), json.keys().asSequence().toSet())
        assertEquals(0L, json.getLong("expected_edited_at"))
        assertEquals(1_700_000_000_123L, JSONObject(editRequest("sealed", 1_700_000_000_123L)).getLong("expected_edited_at"))
    }

    @Test
    fun aStateNamesTheRoomsAndTellsLostFromDeleted() {
        val seen = ArrayList<JSONObject>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/messages/state") { ex ->
            seen += JSONObject(ex.requestBody.readBytes().toString(Charsets.UTF_8))
            val reply = """{"messages":[
                {"id":"m1","room_id":"rm_1","deleted":false,"edited_at":0,"lost":true},
                {"id":"m2","room_id":"rm_2","deleted":true,"edited_at":0,"lost":true},
                {"id":"m3","room_id":"rm_2","deleted":false,"edited_at":0}]}""".toByteArray()
            ex.sendResponseHeaders(200, reply.size.toLong())
            ex.responseBody.use { it.write(reply) }
        }
        server.start()
        val states = try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            HttpChatServerClient(api, "http://127.0.0.1:${server.address.port}", "token")
                .messageStates((1..51).associate { "m$it" to if (it == 1) "rm_1" else "rm_2" })
        } finally {
            server.stop(0)
        }
        // At most 50 at a time, and a room for each one.
        assertEquals(listOf(50, 1), seen.map { it.getJSONArray("ids").length() })
        assertEquals(listOf(50, 1), seen.map { it.getJSONArray("room_ids").length() })
        assertEquals(listOf("rm_1", "rm_2"), (0..1).map { seen[0].getJSONArray("room_ids").getString(it) })
        assertEquals("m51" to "rm_2", seen[1].getJSONArray("ids").getString(0) to seen[1].getJSONArray("room_ids").getString(0))
        assertEquals(listOf(true, false, false), states.take(3).map { it.lost })
        assertEquals(listOf(false, true, false), states.take(3).map { it.deleted })
    }

    @Test
    fun aMessageCarriesTheNameTheServerSends() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/rooms/rm_1/messages") { ex ->
            // KyMessages-Native's store.Message; sender_name is left out when it is empty.
            val reply = """{"messages":[
                {"id":"m1","tenant_id":"t","room_id":"rm_1","seq":1,"sender_id":"u_1","sender_name":"Ana Lima","encoding":"e2ee_room_v1","body":"x","created_at":1700000000000},
                {"id":"m2","tenant_id":"t","room_id":"rm_1","seq":2,"sender_id":"u_2","encoding":"e2ee_room_v1","body":"x","created_at":1700000000001}
                ]}""".toByteArray()
            ex.sendResponseHeaders(200, reply.size.toLong())
            ex.responseBody.use { it.write(reply) }
        }
        server.start()
        val page = try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            HttpChatServerClient(api, "http://127.0.0.1:${server.address.port}", "token").listMessages("rm_1")
        } finally {
            server.stop(0)
        }
        assertEquals(listOf("Ana Lima", "u_2"), page.messages.map { it.senderName })
    }

    @Test
    fun anAnswerWithoutMessagesIsNotAnEmptyOne() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/messages/state") { ex ->
            ex.sendResponseHeaders(200, 2)
            ex.responseBody.use { it.write("{}".toByteArray()) }
        }
        server.start()
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val client = HttpChatServerClient(api, "http://127.0.0.1:${server.address.port}", "token")
            assertThrows(java.io.IOException::class.java) { client.messageStates(mapOf("m1" to "rm_1")) }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun uploadsAreReadWithTheirNamesMadeSafe() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/rooms/rm_1/messages/m1") { ex ->
            val reply = """{"message":{"id":"m1","room_id":"rm_1","attachments":[
                {"id":"att_1","filename":"../plan.pdf"},{"id":"att_2"},"att_3",{"filename":"no id"}]}}""".toByteArray()
            ex.sendResponseHeaders(200, reply.size.toLong())
            ex.responseBody.use { it.write(reply) }
        }
        server.start()
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val m = HttpChatServerClient(api, "http://127.0.0.1:${server.address.port}", "token").getMessage("rm_1", "m1")
            assertEquals(listOf("att_1", "att_2", "att_3"), m.attachmentIds)
            assertEquals(mapOf("att_1" to ".._plan.pdf"), m.attachmentNames)
        } finally {
            server.stop(0)
        }
    }
}

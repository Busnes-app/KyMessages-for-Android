package org.kysecurity.messages.core.crypto

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

/**
 * Verifies Kotlin `XWing`, `HybridSig`, and `E2eeId` against every shared vector in
 * `KyMessages-Native/internal/e2eeid/testdata/vectors.json` (77 vectors across all 23 operations).
 */
class E2eeIdVectorsTest {
    @Test
    fun passesAllSharedKyMessagesNativeVectors() {
        val stream = javaClass.classLoader!!.getResourceAsStream("e2eeid/vectors.json")
        assertNotNull("Missing test resource e2eeid/vectors.json", stream)
        val vectors = JSONArray(stream!!.bufferedReader(StandardCharsets.UTF_8).readText())
        assertTrue("Expected at least 70 vectors", vectors.length() >= 70)

        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val name = v.getString("name")
            val call = v.getString("call")
            val argsArr = v.getJSONArray("args")
            val args = List(argsArr.length()) { idx -> argsArr.getString(idx) }
            val wantErr = v.optBoolean("error", false)

            if (wantErr) {
                var threw = false
                try {
                    invoke(call, args)
                } catch (_: Exception) {
                    threw = true
                }
                assertTrue("Vector #$i ($name) expected error for $call", threw)
            } else {
                val actual = invoke(call, args)
                val want = v.get("want")
                when (want) {
                    is JSONObject -> {
                        val actualMap = actual as Map<*, *>
                        for (k in want.keys()) {
                            assertEquals("Vector #$i ($name) field $k", want.getString(k), actualMap[k])
                        }
                    }
                    else -> assertEquals("Vector #$i ($name)", want, actual)
                }
            }
        }
    }

    private fun invoke(call: String, a: List<String>): Any = when (call) {
        "masterPublic" -> {
            val priv = E2eeId.masterFromSeed(E2eeId.decodeBase64(a[0]))
            val pub = priv.publicKey
            mapOf(
                "public_key" to E2eeId.encodeBase64(pub.bytes),
                "fingerprint" to E2eeId.fingerprintHex(pub),
            )
        }
        "fingerprint" -> {
            val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(a[0]))
            E2eeId.fingerprintHex(pub)
        }
        "xwingPublic" -> {
            val priv = XWing.fromSeed(E2eeId.decodeBase64(a[0]))
            E2eeId.encodeBase64(priv.publicKey.bytes)
        }
        "hash" -> {
            val parts = a.map { it.toByteArray(StandardCharsets.UTF_8) }.toTypedArray()
            E2eeId.toHex(java.security.MessageDigest.getInstance("SHA-256").digest(E2eeId.fields(*parts)))
        }
        "verifyMaster" -> verifySafe(a[0], E2eeId.DOMAIN_MASTER, a[3]) { pub ->
            E2eeId.masterSelfMessage(a[1], a[2], pub)
        }
        "verifyDevice" -> verifySafe(a[0], E2eeId.DOMAIN_DEVICE, a[6]) {
            E2eeId.deviceMessage(a[1], a[2], a[3], a[4], a[5])
        }
        "verifyDeviceV3" -> verifySafe(a[0], E2eeId.DOMAIN_DEVICE_V3, a[7]) {
            val xw = XWing.parsePublicKey(E2eeId.decodeBase64(a[6]))
            E2eeId.deviceMessageV3(a[1], a[2], a[3], a[4], a[5], xw.bytes)
        }
        "verifyBackupKey" -> verifySafe(a[0], E2eeId.DOMAIN_BACKUP_KEY, a[5]) {
            val version = a[3].toLong().also { require(it >= 1) }
            E2eeId.backupKeyMessage(a[1], a[2], version, E2eeId.decodeBase64(a[4]))
        }
        "verifyDeviceList" -> verifySafe(a[0], E2eeId.DOMAIN_DEVICE_LIST, a[6]) {
            val version = a[3].toLong().also { require(it >= 1) }
            val epoch = a[4].toLong().also { require(it >= 1) }
            val arr = JSONArray(a[5])
            val ids = List(arr.length()) { arr.getString(it) }
            E2eeId.deviceListMessage(a[1], a[2], version, epoch, ids)
        }
        "verifyDeviceListReserve" -> verifySafe(a[0], E2eeId.DOMAIN_DEVICE_LIST_RESERVE, a[6]) {
            val version = a[3].toLong().also { require(it >= 1) }
            val expectedEpoch = a[4].toLong().also { require(it >= 0) }
            require(a[5].length == 64)
            E2eeId.deviceListReserveMessage(a[1], a[2], version, expectedEpoch, a[5])
        }
        "verifyPinsWrite" -> verifySafe(a[0], E2eeId.DOMAIN_PINS_WRITE, a[6]) {
            val version = a[3].toLong().also { require(it >= 1) }
            val counter = a[4].toLong().also { require(it >= 1) }
            E2eeId.pinsWriteMessage(a[1], a[2], version, counter, E2eeId.decodeBase64(a[5]))
        }
        "verifyBotDevices" -> {
            val devs = parseBotDevices(a[6])
            val domain = E2eeId.botDevicesDomain(devs)
            verifySafe(a[0], domain, a[7]) {
                val version = a[3].toLong().also { require(it >= 1) }
                val epoch = a[5].toLong().also { require(it >= 1) }
                E2eeId.botDevicesMessage(a[1], a[2], version, a[4], epoch, devs)
            }
        }
        "verifyBackupWrite" -> verifySafe(a[0], E2eeId.DOMAIN_BACKUP_WRITE, a[6]) {
            val version = a[3].toLong().also { require(it >= 1) }
            val gen = a[4].toLong().also { require(it >= 0) }
            val arr = JSONArray(a[5])
            val entries = ArrayList<E2eeId.BackupEntry>(arr.length())
            val sealed = ArrayList<ByteArray>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                entries += E2eeId.BackupEntry(
                    roomId = o.getString("room_id"),
                    senderKey = o.getString("sender_key"),
                    sessionId = o.getString("session_id"),
                    firstIndex = o.getLong("first_index"),
                )
                sealed += E2eeId.decodeBase64(o.getString("sealed"))
            }
            E2eeId.backupWriteMessage(a[1], a[2], version, gen, entries, sealed)
        }
        "recoveryFormat" -> E2eeId.formatRecoveryKey(E2eeId.decodeBase64(a[0]))
        "recoveryParse" -> E2eeId.encodeBase64(E2eeId.parseRecoveryKey(a[0]))
        "recoveryUnwrap" -> {
            val out = E2eeId.unwrapRecovery(
                recoveryKey = E2eeId.decodeBase64(a[0]),
                purpose = a[1],
                tenantId = a[2],
                userId = a[3],
                wrapped = E2eeId.decodeBase64(a[4]),
            )
            E2eeId.encodeBase64(out)
        }
        "pinsOpen" -> {
            val counter = a[3].toLong().also { require(it >= 1) }
            val out = E2eeId.openPins(
                masterSeed = E2eeId.decodeBase64(a[0]),
                tenantId = a[1],
                userId = a[2],
                counter = counter,
                sealed = E2eeId.decodeBase64(a[4]),
            )
            E2eeId.encodeBase64(out)
        }
        "backupOpen" -> {
            val priv = XWing.fromSeed(E2eeId.decodeBase64(a[0]))
            val masterSeed = E2eeId.decodeBase64(a[1])
            val entry = E2eeId.BackupEntry(a[2], a[3], a[4], a[5].toLong())
            val out = E2eeId.openBackup(priv, masterSeed, entry, E2eeId.decodeBase64(a[6]))
            E2eeId.encodeBase64(out)
        }
        "roomKeyOpen" -> {
            val priv = XWing.fromSeed(E2eeId.decodeBase64(a[0]))
            val ref = E2eeId.RoomKeyRef(a[1], a[2], a[3], a[4], a[5], a[6], a[7])
            String(E2eeId.openRoomKey(priv, ref, E2eeId.decodeBase64(a[8])), StandardCharsets.UTF_8)
        }
        "callKeyOpen" -> {
            val priv = XWing.fromSeed(E2eeId.decodeBase64(a[0]))
            val ref = E2eeId.CallKeyRef(a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8])
            String(E2eeId.openCallKey(priv, ref, E2eeId.decodeBase64(a[9])), StandardCharsets.UTF_8)
        }
        "qrParse" -> {
            val q = E2eeId.QrCode.parse(E2eeId.decodeBase64Url(a[0]))
            mapOf(
                "pairing_id" to E2eeId.encodeBase64Url(q.pairingId),
                "secret" to E2eeId.encodeBase64(q.secret),
                "fingerprint" to E2eeId.toHex(q.fingerprint),
            )
        }
        "comparisonCode" -> {
            E2eeId.comparisonCode(
                secret = E2eeId.decodeBase64(a[0]),
                pairingId = a[1],
                newDevice = a[2],
                ephemeralPub = E2eeId.decodeBase64(a[3]),
            )
        }
        "transferOpen" -> {
            val priv = XWing.fromSeed(E2eeId.decodeBase64(a[0]))
            val keys = E2eeId.openTransfer(
                ephemeral = priv,
                secret = E2eeId.decodeBase64(a[1]),
                pairingId = a[2],
                verifiedDevice = a[3],
                newDevice = a[4],
                sealed = E2eeId.decodeBase64(a[5]),
            )
            val (ms, bs) = E2eeId.decodeTransferKeys(keys)
            mapOf(
                "master_seed" to E2eeId.encodeBase64(ms),
                "backup_seed" to E2eeId.encodeBase64(bs),
            )
        }
        else -> error("Unhandled vector call: $call")
    }

    private fun parseBotDevices(json: String): List<E2eeId.BotDevice> = try {
        val arr = JSONArray(json)
        List(arr.length()) { i ->
            val o = arr.getJSONObject(i)
            E2eeId.BotDevice(
                deviceId = o.getString("device_id"),
                curve25519 = o.getString("curve25519"),
                ed25519 = o.getString("ed25519"),
                xwingKey = o.optString("xwing_key", ""),
            )
        }
    } catch (_: Exception) {
        emptyList()
    }

    private fun verifySafe(
        pubB64: String,
        domain: String,
        sigB64: String,
        msgBuilder: (HybridSig.PublicKey) -> ByteArray,
    ): Boolean = try {
        val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(pubB64))
        val sig = E2eeId.decodeBase64(sigB64)
        val msg = msgBuilder(pub)
        pub.verify(domain, msg, sig)
    } catch (_: Exception) {
        false
    }
}

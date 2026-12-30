package org.kysecurity.messages.core.crypto

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import java.io.IOException
import java.net.URLEncoder

data class SignedKeyPayload(
    val keyId: String,
    val key: String,
    val signature: String,
)

data class DeviceUploadKeys(
    val curve25519: String,
    val ed25519: String,
    val signature: String,
)

data class KeyUploadRequest(
    val deviceId: String,
    val deviceKeys: DeviceUploadKeys? = null,
    val oneTimeKeys: List<SignedKeyPayload> = emptyList(),
    val fallbackKey: SignedKeyPayload? = null,
)

data class KeyUploadResponse(
    val oneTimeKeyCount: Int,
    val hasFallbackKey: Boolean,
)

data class ClaimedOneTimeKey(
    val userId: String,
    val deviceId: String,
    val keyId: String,
    val key: String,
    val signature: String,
    val fallback: Boolean,
)

data class OutboundToDeviceMessage(
    val userId: String,
    val deviceId: String,
    val type: String,
    val content: String,
)

data class InboundToDeviceMessage(
    val id: Long,
    val senderUserId: String,
    val senderDeviceId: String,
    val senderKeys: DeviceKeyRecord,
    val type: String,
    val content: String,
    val sentAt: Long,
)

data class ServerMasterIdentity(
    val version: Long,
    val masterKey: String,
    val selfSignature: String,
    val deviceList: SignedDeviceList?,
    val backupPublicKey: String,
    val backupSignature: String,
    val backupGeneration: Long,
    val wrappedMasterKey: String,
    val wrappedBackupKey: String,
    val pinsCounter: Long,
    val pinsSealed: String,
)

data class GetMasterResponse(
    val tenantId: String,
    val master: ServerMasterIdentity?,
    /** A number that changes with each restore of the server from a backup; 0 for none. Only ever compared. */
    val restore: Long = 0L,
)

data class ReserveDeviceListResponse(
    val epoch: Long,
    val expiresInMs: Long,
)

data class BackupEntryPayload(
    val roomId: String,
    val senderKey: String,
    val sessionId: String,
    val firstIndex: Long,
    val sealed: String,
)

data class BackupPageResponse(
    val version: Long,
    val generation: Long,
    val sessions: List<BackupEntryPayload>,
    val more: Boolean,
)

data class BackupPutResponse(
    val stored: Int,
    val kept: Int,
    val full: Boolean,
    val refused: List<Int>,
) {
    /** Whether this accounts for each of [sent] entries exactly once. Anything else says nothing about any of them. */
    fun covers(sent: Int): Boolean = stored >= 0 && kept >= 0 &&
        stored.toLong() + kept + refused.size == sent.toLong() &&
        refused.toSet().size == refused.size && refused.all { it in 0 until sent }
}

data class PairingStartResponse(
    val pairingId: String,
    val expiresAt: Long,
    val expiresInMs: Long,
)

data class PairingStateResponse(
    val pairingId: String,
    val initiatorDevice: String,
    val newDevice: String,
    val ephemeralKey: String,
    val sealed: Boolean,
    val expiresAt: Long,
    val expiresInMs: Long,
)

data class PairingConsumeResponse(
    val initiatorDevice: String,
    val sealed: String,
)

class KeyServerConflictException(
    message: String,
    val retryInMs: Long? = null,
) : Exception(message)

class KeyServerStepUpException(message: String) : Exception(message)

interface KeyServerClient {
    fun uploadKeys(request: KeyUploadRequest): KeyUploadResponse
    fun queryKeys(userIds: List<String>): KeyQueryBatch
    fun claimKeys(devices: List<Pair<String, String>>): List<ClaimedOneTimeKey>
    fun sendToDevice(deviceId: String, messages: List<OutboundToDeviceMessage>)
    fun fetchToDevice(deviceId: String, after: Long = 0L): List<InboundToDeviceMessage>
    fun ackToDevice(deviceId: String, ids: List<Long>)
    fun deleteDevice(deviceId: String)

    /** The users in a room now, or null if this user is not in it or there is no such room. Throws if that isn't certain. */
    fun roomMembers(roomId: String): Set<String>?

    fun getMaster(): GetMasterResponse
    fun putMaster(
        expectedVersion: Long,
        masterKey: String,
        selfSignature: String,
        backupPublicKey: String,
        backupSignature: String,
        wrappedMasterKey: String,
        wrappedBackupKey: String,
    ): Long

    fun putPins(version: Long, expectedCounter: Long, sealed: String, signature: String): Long

    /** Gives the server back a pin set it had with [counter], over the older one it shows. */
    fun putKeptPins(version: Long, expectedCounter: Long, counter: Long, sealed: String, signature: String): Long

    fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?)
    fun reserveDeviceList(version: Long, expectedEpoch: Long, digest: String, signature: String): ReserveDeviceListResponse
    fun putDeviceList(version: Long, expectedEpoch: Long, epoch: Long, deviceIds: List<String>, signature: String): Long

    /** Gives the server back a device list it had, with the signature it had. */
    fun putKeptDeviceList(version: Long, epoch: Long, deviceIds: List<String>, signature: String): Long

    fun getBackup(
        version: Long,
        afterRoom: String = "",
        afterSender: String = "",
        afterSession: String = "",
    ): BackupPageResponse

    fun putBackup(
        version: Long,
        generation: Long,
        sessions: List<BackupEntryPayload>,
        signature: String,
    ): BackupPutResponse

    fun deleteBackup(version: Long): Long

    fun startPairing(deviceId: String): PairingStartResponse
    fun getPairing(pairingId: String): PairingStateResponse
    fun joinPairing(pairingId: String, deviceId: String, ephemeralKey: String)
    fun sealPairing(pairingId: String, deviceId: String, sealed: String)
    fun consumePairing(pairingId: String, deviceId: String): PairingConsumeResponse
    fun deletePairing(pairingId: String, unsealedOnly: Boolean = false)
}

/**
 * HTTP implementation of [KeyServerClient] targeting `KyMessages-Native` E2EE key and
 * to-device endpoints. Every request goes through [AuthApi.sendAuthenticatedJson].
 */
class HttpKeyServerClient(
    private val authApi: AuthApi,
    private val origin: String,
    private val sessionToken: String,
    private val pin: String? = null,
) : KeyServerClient {

    override fun uploadKeys(request: KeyUploadRequest): KeyUploadResponse {
        val body = JSONObject().apply {
            put("device_id", request.deviceId)
            request.deviceKeys?.let { dk ->
                put(
                    "device_keys",
                    JSONObject()
                        .put("curve25519", dk.curve25519)
                        .put("ed25519", dk.ed25519)
                        .put("signature", dk.signature),
                )
            }
            put(
                "one_time_keys",
                JSONArray().apply {
                    for (k in request.oneTimeKeys) {
                        put(
                            JSONObject()
                                .put("key_id", k.keyId)
                                .put("key", k.key)
                                .put("signature", k.signature),
                        )
                    }
                },
            )
            request.fallbackKey?.let { fk ->
                put(
                    "fallback_key",
                    JSONObject()
                        .put("key_id", fk.keyId)
                        .put("key", fk.key)
                        .put("signature", fk.signature),
                )
            }
        }
        val json = callObject("POST", "/api/v1/keys/upload", body.toString())
        return KeyUploadResponse(
            oneTimeKeyCount = json.optInt("one_time_key_count", 0),
            hasFallbackKey = json.optBoolean("has_fallback_key", false),
        )
    }

    override fun queryKeys(userIds: List<String>): KeyQueryBatch {
        val body = JSONObject().put("user_ids", JSONArray(userIds))
        val json = callObject("POST", "/api/v1/keys/query", body.toString(), maxBytes = QUERY_KEYS_MAX_BYTES)
        val tenantId = json.optString("tenant_id", "")
        val devicesOut = LinkedHashMap<String, List<DeviceKeyRecord>>()
        val devicesObj = json.optJSONObject("devices")
        if (devicesObj != null) {
            val keys = devicesObj.keys()
            while (keys.hasNext()) {
                val uid = keys.next()
                val arr = devicesObj.optJSONArray(uid) ?: continue
                val list = ArrayList<DeviceKeyRecord>(arr.length())
                for (i in 0 until arr.length()) {
                    val d = arr.optJSONObject(i) ?: continue
                    list += parseDeviceRecord(d)
                }
                devicesOut[uid] = list
            }
        }
        val mastersOut = LinkedHashMap<String, MasterKeyRecord>()
        val mastersObj = json.optJSONObject("master_keys")
        if (mastersObj != null) {
            val keys = mastersObj.keys()
            while (keys.hasNext()) {
                val uid = keys.next()
                val m = mastersObj.optJSONObject(uid) ?: continue
                mastersOut[uid] = parseMasterRecord(m)
            }
        }
        val botsOut = LinkedHashMap<String, BotDeviceListRecord>()
        val botsObj = json.optJSONObject("bot_devices")
        if (botsObj != null) {
            val keys = botsObj.keys()
            while (keys.hasNext()) {
                val botId = keys.next()
                val b = botsObj.optJSONObject(botId) ?: continue
                val devArr = b.optJSONArray("devices") ?: JSONArray()
                val devs = ArrayList<E2eeId.BotDevice>(devArr.length())
                for (i in 0 until devArr.length()) {
                    val item = devArr.optJSONObject(i) ?: continue
                    devs += E2eeId.BotDevice(
                        deviceId = item.optString("device_id", ""),
                        curve25519 = item.optString("curve25519", ""),
                        ed25519 = item.optString("ed25519", ""),
                        xwingKey = item.optString("xwing_key", ""),
                    )
                }
                botsOut[botId] = BotDeviceListRecord(
                    ownerUserId = b.optString("owner_id", ""),
                    version = b.optLong("version", 0L),
                    epoch = b.optLong("epoch", 0L),
                    devices = devs,
                    signature = b.optString("signature", ""),
                )
            }
        }
        return KeyQueryBatch(
            tenantId = tenantId,
            devices = devicesOut,
            masterKeys = mastersOut,
            botDevices = botsOut,
        )
    }

    override fun claimKeys(devices: List<Pair<String, String>>): List<ClaimedOneTimeKey> {
        val arr = JSONArray()
        for ((uid, did) in devices) {
            arr.put(JSONObject().put("user_id", uid).put("device_id", did))
        }
        val json = callObject("POST", "/api/v1/keys/claim", JSONObject().put("devices", arr).toString(), maxBytes = CLAIM_KEYS_MAX_BYTES)
        // An answer without a list is a failed request, not "no device has a key": the caller skips
        // the devices that are missing from the list.
        val keysArr = json.getJSONArray("keys")
        val out = ArrayList<ClaimedOneTimeKey>(keysArr.length())
        for (i in 0 until keysArr.length()) {
            val item = keysArr.optJSONObject(i) ?: continue
            out += ClaimedOneTimeKey(
                userId = item.optString("user_id", ""),
                deviceId = item.optString("device_id", ""),
                keyId = item.optString("key_id", ""),
                key = item.optString("key", ""),
                signature = item.optString("signature", ""),
                fallback = item.optBoolean("fallback", false),
            )
        }
        return out
    }

    override fun sendToDevice(deviceId: String, messages: List<OutboundToDeviceMessage>) {
        val arr = JSONArray()
        for (m in messages) {
            arr.put(
                JSONObject()
                    .put("user_id", m.userId)
                    .put("device_id", m.deviceId)
                    .put("type", m.type)
                    .put("content", m.content),
            )
        }
        val body = JSONObject().put("device_id", deviceId).put("messages", arr)
        callObject("PUT", "/api/v1/to-device", body.toString())
    }

    override fun fetchToDevice(deviceId: String, after: Long): List<InboundToDeviceMessage> {
        val q = StringBuilder("/api/v1/to-device?device_id=").append(enc(deviceId))
        if (after > 0L) q.append("&after=").append(after)
        val json = callObject("GET", q.toString(), null, maxBytes = TO_DEVICE_MAX_BYTES)
        val arr = json.optJSONArray("messages") ?: return emptyList()
        val out = ArrayList<InboundToDeviceMessage>(arr.length())
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val sk = item.optJSONObject("sender_keys") ?: continue
            out += InboundToDeviceMessage(
                id = item.optLong("id", 0L),
                senderUserId = item.optString("sender_user_id", ""),
                senderDeviceId = item.optString("sender_device_id", ""),
                senderKeys = parseDeviceRecord(sk),
                type = item.optString("type", ""),
                content = item.optString("content", ""),
                sentAt = item.optLong("sent_at", 0L),
            )
        }
        return out
    }

    override fun roomMembers(roomId: String): Set<String>? {
        // The server has no such ID, and in a path these would name something else.
        if (roomId.isBlank() || roomId == "." || roomId == "..") return null
        val json = try {
            callObject("GET", "/api/v1/rooms/${enc(roomId)}", null, maxBytes = ROOM_MAX_BYTES)
        } catch (e: AuthApiException) {
            // Only the server's own answer counts, not a 404 from something in front of it.
            if (e.statusCode == 404 && e.message == NO_SUCH_ROOM) return null
            throw e
        }
        val members = json.optJSONArray("members")
        if (json.optJSONObject("room")?.optString("id") != roomId || members == null || members.length() == 0) {
            throw IOException("The server's answer about a room is incomplete.")
        }
        return (0 until members.length()).mapTo(LinkedHashSet()) { i ->
            members.optJSONObject(i)?.optString("user_id")?.takeIf { it.isNotBlank() }
                ?: throw IOException("The server's answer about a room is incomplete.")
        }
    }

    override fun ackToDevice(deviceId: String, ids: List<Long>) {
        val arr = JSONArray()
        for (id in ids) arr.put(id)
        val body = JSONObject().put("device_id", deviceId).put("ids", arr)
        callExpectOk("POST", "/api/v1/to-device/ack", body.toString())
    }

    override fun deleteDevice(deviceId: String) {
        callExpectOk("DELETE", "/api/v1/keys/devices/${enc(deviceId)}", null)
    }

    override fun getMaster(): GetMasterResponse {
        val json = callObject("GET", "/api/v1/keys/master", null, maxBytes = MASTER_MAX_BYTES)
        val tenantId = json.optString("tenant_id", "")
        val masterObj = json.optJSONObject("master")
        val master = masterObj?.let { m ->
            val bk = m.optJSONObject("backup_key")
            val rec = m.optJSONObject("recovery")
            val pins = m.optJSONObject("pins")
            ServerMasterIdentity(
                version = m.optLong("version", 0L),
                masterKey = m.optString("master_key", ""),
                selfSignature = m.optString("self_signature", ""),
                deviceList = m.optJSONObject("device_list")?.let(::parseDeviceList),
                backupPublicKey = bk?.optString("public_key", "").orEmpty(),
                backupSignature = bk?.optString("signature", "").orEmpty(),
                backupGeneration = m.optLong("backup_generation", 0L),
                wrappedMasterKey = rec?.optString("wrapped_master_key", "").orEmpty(),
                wrappedBackupKey = rec?.optString("wrapped_backup_key", "").orEmpty(),
                pinsCounter = pins?.optLong("counter", 0L) ?: 0L,
                pinsSealed = pins?.optString("sealed", "").orEmpty(),
            )
        }
        return GetMasterResponse(tenantId = tenantId, master = master, restore = json.optLong("restore", 0L))
    }

    override fun putMaster(
        expectedVersion: Long,
        masterKey: String,
        selfSignature: String,
        backupPublicKey: String,
        backupSignature: String,
        wrappedMasterKey: String,
        wrappedBackupKey: String,
    ): Long {
        val body = JSONObject()
            .put("expected_version", expectedVersion)
            .put("master_key", masterKey)
            .put("self_signature", selfSignature)
            .put(
                "backup_key",
                JSONObject()
                    .put("public_key", backupPublicKey)
                    .put("signature", backupSignature),
            )
            .put(
                "recovery",
                JSONObject()
                    .put("wrapped_master_key", wrappedMasterKey)
                    .put("wrapped_backup_key", wrappedBackupKey),
            )
        val json = callObject("PUT", "/api/v1/keys/master", body.toString())
        return json.optLong("version", expectedVersion + 1)
    }

    override fun putPins(version: Long, expectedCounter: Long, sealed: String, signature: String): Long {
        val body = JSONObject()
            .put("version", version)
            .put("expected_counter", expectedCounter)
            .put("sealed", sealed)
            .put("signature", signature)
        val json = callObject("PUT", "/api/v1/keys/pins", body.toString())
        return json.optLong("counter", expectedCounter + 1)
    }

    override fun putKeptPins(version: Long, expectedCounter: Long, counter: Long, sealed: String, signature: String): Long {
        val body = JSONObject()
            .put("version", version)
            .put("expected_counter", expectedCounter)
            .put("counter", counter)
            .put("sealed", sealed)
            .put("signature", signature)
        val json = callObject("PUT", "/api/v1/keys/pins", body.toString())
        return json.optLong("counter", counter)
    }

    override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
        val body = JSONObject()
            .put("version", version)
            .put("signature", signature)
        if (!xwingKey.isNullOrEmpty()) {
            body.put("xwing_key", xwingKey)
        }
        callExpectOk("POST", "/api/v1/keys/devices/${enc(deviceId)}/signature", body.toString())
    }

    override fun reserveDeviceList(
        version: Long,
        expectedEpoch: Long,
        digest: String,
        signature: String,
    ): ReserveDeviceListResponse {
        val body = JSONObject()
            .put("version", version)
            .put("expected_epoch", expectedEpoch)
            .put("digest", digest)
            .put("signature", signature)
        val json = callObject("POST", "/api/v1/keys/devices/list/reserve", body.toString())
        return ReserveDeviceListResponse(
            epoch = json.optLong("epoch", 0L),
            expiresInMs = json.optLong("expires_in_ms", 0L),
        )
    }

    override fun putDeviceList(
        version: Long,
        expectedEpoch: Long,
        epoch: Long,
        deviceIds: List<String>,
        signature: String,
    ): Long {
        val body = JSONObject()
            .put("version", version)
            .put("expected_epoch", expectedEpoch)
            .put("epoch", epoch)
            .put("device_ids", JSONArray(deviceIds))
            .put("signature", signature)
        val json = callObject("PUT", "/api/v1/keys/devices/list", body.toString())
        return json.optLong("epoch", epoch)
    }

    override fun putKeptDeviceList(version: Long, epoch: Long, deviceIds: List<String>, signature: String): Long {
        val body = JSONObject()
            .put("version", version)
            .put("expected_epoch", 0L)
            .put("epoch", epoch)
            .put("device_ids", JSONArray(deviceIds))
            .put("signature", signature)
            .put("kept", true)
        val json = callObject("PUT", "/api/v1/keys/devices/list", body.toString())
        return json.optLong("epoch", epoch)
    }

    override fun getBackup(
        version: Long,
        afterRoom: String,
        afterSender: String,
        afterSession: String,
    ): BackupPageResponse {
        val path = StringBuilder("/api/v1/keys/backup?version=").append(version)
        if (afterRoom.isNotEmpty()) path.append("&after_room=").append(enc(afterRoom))
        if (afterSender.isNotEmpty()) path.append("&after_sender=").append(enc(afterSender))
        if (afterSession.isNotEmpty()) path.append("&after_session=").append(enc(afterSession))
        val json = callObject("GET", path.toString(), null, maxBytes = 2 * 1024 * 1024)
        val arr = json.optJSONArray("sessions") ?: JSONArray()
        val sessions = ArrayList<BackupEntryPayload>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.optJSONObject(i) ?: continue
            sessions += BackupEntryPayload(
                roomId = s.optString("room_id", ""),
                senderKey = s.optString("sender_key", ""),
                sessionId = s.optString("session_id", ""),
                firstIndex = s.optLong("first_index", 0L),
                sealed = s.optString("sealed", ""),
            )
        }
        return BackupPageResponse(
            version = json.optLong("version", version),
            generation = json.optLong("generation", 0L),
            sessions = sessions,
            more = json.optBoolean("more", false),
        )
    }

    override fun putBackup(
        version: Long,
        generation: Long,
        sessions: List<BackupEntryPayload>,
        signature: String,
    ): BackupPutResponse {
        val arr = JSONArray()
        for (s in sessions) {
            arr.put(
                JSONObject()
                    .put("room_id", s.roomId)
                    .put("sender_key", s.senderKey)
                    .put("session_id", s.sessionId)
                    .put("first_index", s.firstIndex)
                    .put("sealed", s.sealed),
            )
        }
        val body = JSONObject()
            .put("version", version)
            .put("generation", generation)
            .put("sessions", arr)
            .put("signature", signature)
        val json = callObject("PUT", "/api/v1/keys/backup", body.toString())
        val refused = json.optJSONArray("refused")
        val answer = BackupPutResponse(
            stored = json.opt("stored") as? Int ?: -1,
            kept = json.opt("kept") as? Int ?: -1,
            full = json.optBoolean("full", false),
            refused = refused?.let { arr -> List(arr.length()) { arr.opt(it) as? Int ?: -1 } } ?: listOf(-1),
        )
        if (!answer.covers(sessions.size)) throw IOException("The server's answer to the key backup is incomplete.")
        return answer
    }

    override fun deleteBackup(version: Long): Long {
        val json = callObject("DELETE", "/api/v1/keys/backup?version=$version", null)
        return json.optLong("generation", 0L)
    }

    override fun startPairing(deviceId: String): PairingStartResponse {
        val body = JSONObject().put("device_id", deviceId)
        val json = callObject("POST", "/api/v1/keys/pairings", body.toString())
        return PairingStartResponse(
            pairingId = json.optString("pairing_id", ""),
            expiresAt = json.optLong("expires_at", 0L),
            expiresInMs = json.optLong("expires_in_ms", 0L),
        )
    }

    override fun getPairing(pairingId: String): PairingStateResponse {
        val json = callObject("GET", "/api/v1/keys/pairings/${enc(pairingId)}", null)
        return PairingStateResponse(
            pairingId = json.optString("pairing_id", pairingId),
            initiatorDevice = json.optString("initiator_device", ""),
            newDevice = json.optString("new_device", ""),
            ephemeralKey = json.optString("ephemeral_key", ""),
            sealed = json.optBoolean("sealed", false),
            expiresAt = json.optLong("expires_at", 0L),
            expiresInMs = json.optLong("expires_in_ms", 0L),
        )
    }

    override fun joinPairing(pairingId: String, deviceId: String, ephemeralKey: String) {
        val body = JSONObject()
            .put("device_id", deviceId)
            .put("ephemeral_key", ephemeralKey)
        callExpectOk("POST", "/api/v1/keys/pairings/${enc(pairingId)}/join", body.toString())
    }

    override fun sealPairing(pairingId: String, deviceId: String, sealed: String) {
        val body = JSONObject()
            .put("device_id", deviceId)
            .put("sealed", sealed)
        callExpectOk("PUT", "/api/v1/keys/pairings/${enc(pairingId)}/sealed", body.toString())
    }

    override fun consumePairing(pairingId: String, deviceId: String): PairingConsumeResponse {
        val body = JSONObject().put("device_id", deviceId)
        val json = callObject("POST", "/api/v1/keys/pairings/${enc(pairingId)}/consume", body.toString())
        return PairingConsumeResponse(
            initiatorDevice = json.optString("initiator_device", ""),
            sealed = json.optString("sealed", ""),
        )
    }

    override fun deletePairing(pairingId: String, unsealedOnly: Boolean) {
        val suffix = if (unsealedOnly) "?unsealed=1" else ""
        callExpectOk("DELETE", "/api/v1/keys/pairings/${enc(pairingId)}$suffix", null)
    }

    private fun callObject(
        method: String,
        path: String,
        body: String?,
        maxBytes: Int = 512 * 1024,
    ): JSONObject {
        val raw = callExpectOk(method, path, body, maxBytes)
        return JSONObject(raw.ifBlank { "{}" })
    }

    private fun callExpectOk(
        method: String,
        path: String,
        body: String?,
        maxBytes: Int = 512 * 1024,
    ): String {
        val (code, respBody) = authApi.sendAuthenticatedJson(
            origin = origin,
            path = path,
            method = method,
            sessionToken = sessionToken,
            body = body,
            pin = pin,
            maxResponseBytes = maxBytes,
        )
        if (code in 200..299) return respBody
        val parsed = try {
            JSONObject(respBody)
        } catch (_: Exception) {
            null
        }
        val msg = parsed?.optString("error", "")?.takeIf { it.isNotBlank() }
            ?: "Key server returned HTTP $code"
        val errorCode = parsed?.optString("code", "")?.takeIf { it.isNotBlank() }
        when (code) {
            409 -> {
                val retry = if (parsed != null && parsed.has("retry_in_ms")) parsed.optLong("retry_in_ms") else null
                throw KeyServerConflictException(msg, retry)
            }
            403 -> {
                if (errorCode == "reauthentication_required" ||
                    parsed?.optBoolean("step_up_required", false) == true ||
                    msg.contains("sign in", ignoreCase = true)
                ) {
                    throw KeyServerStepUpException(msg)
                }
                throw AuthApiException(code, msg, errorCode)
            }
            else -> throw AuthApiException(code, msg, errorCode)
        }
    }

    private fun parseDeviceRecord(obj: JSONObject): DeviceKeyRecord = DeviceKeyRecord(
        deviceId = obj.optString("device_id", ""),
        curve25519 = obj.optString("curve25519", ""),
        ed25519 = obj.optString("ed25519", ""),
        signature = obj.optString("signature", ""),
        masterSignature = obj.optString("master_signature", ""),
        xwingKey = obj.optString("xwing_key", ""),
    )

    private fun parseMasterRecord(obj: JSONObject): MasterKeyRecord = MasterKeyRecord(
        version = obj.optLong("version", 0L),
        masterKey = obj.optString("master_key", ""),
        selfSignature = obj.optString("self_signature", ""),
        deviceList = obj.optJSONObject("device_list")?.let(::parseDeviceList),
    )

    private fun parseDeviceList(obj: JSONObject): SignedDeviceList {
        val arr = obj.optJSONArray("device_ids") ?: JSONArray()
        val ids = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            ids += arr.optString(i, "")
        }
        return SignedDeviceList(
            epoch = obj.optLong("epoch", 0L),
            deviceIds = ids,
            signature = obj.optString("signature", ""),
        )
    }

    private fun enc(value: String): String = URLEncoder.encode(value, Charsets.UTF_8.name())

    companion object {
        private const val QUERY_KEYS_MAX_BYTES = 8 * 1024 * 1024
        private const val TO_DEVICE_MAX_BYTES = 4 * 1024 * 1024
        private const val ROOM_MAX_BYTES = 4 * 1024 * 1024
        private const val NO_SUCH_ROOM = "Room not found"
        private const val CLAIM_KEYS_MAX_BYTES = 2 * 1024 * 1024
        private const val MASTER_MAX_BYTES = 2 * 1024 * 1024
    }
}

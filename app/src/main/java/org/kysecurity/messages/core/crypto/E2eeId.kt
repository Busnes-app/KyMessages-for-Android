package org.kysecurity.messages.core.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Exact Kotlin implementation of `KyMessages-Native/internal/e2eeid/e2eeid.go`:
 * hybrid master-key statements, fingerprints, Crockford base32 recovery keys,
 * recovery wraps, synced TOFU pin sealing, X-Wing key backup, E7 room-key sealing,
 * E6 call-key sealing, and two-layer QR verification transfers.
 */
object E2eeId {
    const val DOMAIN_MASTER = "kymessages.master.v1"
    const val DOMAIN_DEVICE = "kymessages.device.v2"
    const val DOMAIN_DEVICE_V3 = "kymessages.device.v3"
    const val DOMAIN_BACKUP_KEY = "kymessages.backup-key.v1"
    const val DOMAIN_DEVICE_LIST = "kymessages.device-list.v1"
    const val DOMAIN_DEVICE_LIST_RESERVE = "kymessages.device-list-reserve.v1"
    const val DOMAIN_PINS_WRITE = "kymessages.pins-write.v1"
    const val DOMAIN_BOT_DEVICES = "kymessages.bot-devices.v1"
    const val DOMAIN_BOT_DEVICES_V2 = "kymessages.bot-devices.v2"
    const val DOMAIN_BACKUP_WRITE = "kymessages.backup-write.v1"

    private const val LABEL_FINGERPRINT = "kymessages.master-fingerprint.v1"
    private const val LABEL_RECOVERY = "kymessages.recovery.v1"
    const val LABEL_RECOVERY_MASTER_KEY = "kymessages.recovery.v1/master-key"
    const val LABEL_RECOVERY_BACKUP_KEY = "kymessages.recovery.v1/backup-key"
    private const val LABEL_RECOVERY_CODE = "kymessages.recovery-key.v1"
    const val INFO_BACKUP = "kymessages.backup.v1"
    const val INFO_QR_TRANSFER = "kymessages.qr-transfer.v1"
    const val INFO_ROOM_KEY = "kymessages.room-key.v1"
    const val INFO_CALL_KEY = "kymessages.call-key.v1"
    private const val INFO_QR_INNER = "kymessages.qr-transfer.v1/inner"
    private const val LABEL_QR_CODE = "kymessages.qr-transfer.v1/code"
    private const val LABEL_PINS = "kymessages.pins.v1"
    private const val LABEL_BACKUP_MAC = "kymessages.backup.v1/mac"

    const val SECRET_BYTES = 32
    const val FINGERPRINT_BYTES = 32
    const val PAIRING_ID_BYTES = 16
    const val MASTER_SEED_BYTES = 2 * HybridSig.SEED_BYTES
    private const val WRAP_VERSION: Byte = 1
    private const val QR_VERSION: Byte = 1
    private const val NONCE_BYTES = 12
    private const val CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    private val random = SecureRandom()
    private val b64Enc = Base64.getEncoder().withoutPadding()
    private val b64Dec = Base64.getDecoder()
    private val b64UrlEnc = Base64.getUrlEncoder().withoutPadding()
    private val b64UrlDec = Base64.getUrlDecoder()

    fun encodeBase64(bytes: ByteArray): String = b64Enc.encodeToString(bytes)
    fun decodeBase64(text: String): ByteArray = b64Dec.decode(text)
    fun encodeBase64Url(bytes: ByteArray): String = b64UrlEnc.encodeToString(bytes)
    fun decodeBase64Url(text: String): ByteArray = b64UrlDec.decode(text)

    fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun fields(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { 4 + it.size }
        val buf = ByteBuffer.allocate(total)
        for (p in parts) {
            buf.putInt(p.size)
            buf.put(p)
        }
        return buf.array()
    }

    private fun utf8(s: String): ByteArray = s.toByteArray(Charsets.UTF_8)

    fun hash(label: String, vararg values: String): String {
        val parts = Array(1 + values.size) { i -> if (i == 0) utf8(label) else utf8(values[i - 1]) }
        return toHex(MessageDigest.getInstance("SHA-256").digest(fields(*parts)))
    }

    fun masterFromSeed(seed: ByteArray): HybridSig.PrivateKey {
        require(seed.size == MASTER_SEED_BYTES) { "e2eeid: master seed must be $MASTER_SEED_BYTES bytes" }
        return HybridSig.fromSeeds(
            seed.copyOfRange(0, HybridSig.SEED_BYTES),
            seed.copyOfRange(HybridSig.SEED_BYTES, MASTER_SEED_BYTES),
        )
    }

    fun masterSeed(key: HybridSig.PrivateKey): ByteArray = key.mldsaSeed + key.edSeed

    fun masterSelfMessage(tenantId: String, userId: String, pub: HybridSig.PublicKey): ByteArray =
        fields(utf8(HybridSig.ALG), utf8(tenantId), utf8(userId), pub.bytes)

    fun deviceMessage(
        tenantId: String,
        userId: String,
        deviceId: String,
        curve25519: String,
        ed25519: String,
    ): ByteArray = fields(
        utf8(HybridSig.ALG),
        utf8(tenantId),
        utf8(userId),
        utf8(deviceId),
        utf8(curve25519),
        utf8(ed25519),
    )

    fun deviceMessageV3(
        tenantId: String,
        userId: String,
        deviceId: String,
        curve25519: String,
        ed25519: String,
        xwingKey: ByteArray,
    ): ByteArray = fields(
        utf8(HybridSig.ALG),
        utf8(tenantId),
        utf8(userId),
        utf8(deviceId),
        utf8(curve25519),
        utf8(ed25519),
        xwingKey,
    )

    fun backupKeyMessage(tenantId: String, userId: String, version: Long, pub: ByteArray): ByteArray =
        fields(utf8(HybridSig.ALG), utf8(tenantId), utf8(userId), utf8(version.toString()), pub)

    fun deviceListMessage(
        tenantId: String,
        userId: String,
        version: Long,
        epoch: Long,
        deviceIds: List<String>,
    ): ByteArray {
        for (i in 1 until deviceIds.size) {
            require(deviceIds[i - 1] < deviceIds[i]) { "e2eeid: device list must be sorted and distinct" }
        }
        val parts = ArrayList<ByteArray>(5 + deviceIds.size)
        parts += utf8(HybridSig.ALG)
        parts += utf8(tenantId)
        parts += utf8(userId)
        parts += utf8(version.toString())
        parts += utf8(epoch.toString())
        for (id in deviceIds) parts += utf8(id)
        return fields(*parts.toTypedArray())
    }

    fun deviceListReserveMessage(
        tenantId: String,
        userId: String,
        version: Long,
        expectedEpoch: Long,
        digest: String,
    ): ByteArray = fields(
        utf8(HybridSig.ALG),
        utf8(tenantId),
        utf8(userId),
        utf8(version.toString()),
        utf8(expectedEpoch.toString()),
        utf8(digest),
    )

    fun deviceListDigest(deviceIds: List<String>): String =
        hash("kymessages.device-list", *deviceIds.toTypedArray())

    data class BotDevice(
        val deviceId: String,
        val curve25519: String,
        val ed25519: String,
        val xwingKey: String = "",
    )

    fun botDevicesDomain(devices: List<BotDevice>): String =
        if (devices.any { it.xwingKey.isNotEmpty() }) DOMAIN_BOT_DEVICES_V2 else DOMAIN_BOT_DEVICES

    fun botDevicesMessage(
        tenantId: String,
        ownerId: String,
        version: Long,
        botId: String,
        epoch: Long,
        devices: List<BotDevice>,
    ): ByteArray {
        val v2 = botDevicesDomain(devices) == DOMAIN_BOT_DEVICES_V2
        val parts = ArrayList<ByteArray>(6 + devices.size * (if (v2) 4 else 3))
        parts += utf8(HybridSig.ALG)
        parts += utf8(tenantId)
        parts += utf8(ownerId)
        parts += utf8(version.toString())
        parts += utf8(botId)
        parts += utf8(epoch.toString())
        for (i in devices.indices) {
            if (i > 0) {
                require(devices[i - 1].deviceId < devices[i].deviceId) {
                    "e2eeid: bot device list must be sorted and distinct"
                }
            }
            val d = devices[i]
            parts += utf8(d.deviceId)
            parts += utf8(d.curve25519)
            parts += utf8(d.ed25519)
            if (v2) {
                val xBytes = if (d.xwingKey.isNotEmpty()) {
                    val decoded = decodeBase64(d.xwingKey)
                    XWing.parsePublicKey(decoded).bytes
                } else {
                    ByteArray(0)
                }
                parts += xBytes
            }
        }
        return fields(*parts.toTypedArray())
    }

    fun botDeviceCode(botId: String, deviceId: String, curve25519: String, ed25519: String, xwingKey: String = ""): String {
        val h = if (xwingKey.isNotEmpty()) {
            hash("kymessages.bot-device-code.v2", botId, deviceId, curve25519, ed25519, xwingKey)
        } else {
            hash("kymessages.bot-device-code.v1", botId, deviceId, curve25519, ed25519)
        }
        return h.substring(0, 20).chunked(4).joinToString("-")
    }

    fun pinsWriteMessage(
        tenantId: String,
        userId: String,
        version: Long,
        counter: Long,
        sealed: ByteArray,
    ): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256").digest(sealed)
        return fields(
            utf8(HybridSig.ALG),
            utf8(tenantId),
            utf8(userId),
            utf8(version.toString()),
            utf8(counter.toString()),
            digest,
        )
    }

    data class BackupEntry(
        val roomId: String,
        val senderKey: String,
        val sessionId: String,
        val firstIndex: Long,
    ) {
        fun encodeFields(): ByteArray = fields(
            utf8(roomId),
            utf8(senderKey),
            utf8(sessionId),
            utf8(firstIndex.toString()),
        )
    }

    fun backupWriteMessage(
        tenantId: String,
        userId: String,
        version: Long,
        generation: Long,
        entries: List<BackupEntry>,
        sealedBlobs: List<ByteArray>,
    ): ByteArray {
        require(entries.size == sealedBlobs.size) { "e2eeid: entries/sealed mismatch" }
        val md = MessageDigest.getInstance("SHA-256")
        val parts = ArrayList<ByteArray>(6 + entries.size * 2)
        parts += utf8(HybridSig.ALG)
        parts += utf8(tenantId)
        parts += utf8(userId)
        parts += utf8(version.toString())
        parts += utf8(generation.toString())
        parts += utf8(entries.size.toString())
        for (i in entries.indices) {
            parts += entries[i].encodeFields()
            parts += md.digest(sealedBlobs[i])
        }
        return fields(*parts.toTypedArray())
    }

    fun fingerprint(pub: HybridSig.PublicKey): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(utf8(LABEL_FINGERPRINT))
        md.update(0)
        md.update(pub.bytes)
        return md.digest()
    }

    fun fingerprintHex(pub: HybridSig.PublicKey): String = toHex(fingerprint(pub))

    // --- Recovery key ---

    fun newSecret(): ByteArray = ByteArray(SECRET_BYTES).also { random.nextBytes(it) }

    private fun recoveryChecksum(key: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(utf8(LABEL_RECOVERY_CODE))
        md.update(0)
        md.update(key)
        return md.digest().copyOfRange(0, 2)
    }

    fun formatRecoveryKey(key: ByteArray): String {
        require(key.size == SECRET_BYTES) { "e2eeid: invalid recovery key" }
        val raw = ByteArray(35)
        raw[0] = 1
        System.arraycopy(key, 0, raw, 1, SECRET_BYTES)
        val csum = recoveryChecksum(key)
        raw[33] = csum[0]
        raw[34] = csum[1]

        val out = StringBuilder(69)
        var acc = 0L
        var bits = 0
        for (c in raw) {
            acc = (acc shl 8) or (c.toInt() and 0xFF).toLong()
            bits += 8
            while (bits >= 5) {
                bits -= 5
                if (out.isNotEmpty() && out.length % 5 == 4) out.append(' ')
                out.append(CROCKFORD[((acc ushr bits) and 31L).toInt()])
            }
        }
        return out.toString()
    }

    fun parseRecoveryKey(text: String): ByteArray {
        val raw = ByteArrayOutputStream(35)
        var acc = 0L
        var bits = 0
        var n = 0
        for (ch in text) {
            val normalized = when (ch) {
                ' ', '-', '\t', '\n', '\r' -> continue
                'o', 'O' -> '0'
                'i', 'I', 'l', 'L' -> '1'
                in 'a'..'z' -> ch - ('a' - 'A')
                else -> ch
            }
            val v = CROCKFORD.indexOf(normalized)
            require(v >= 0 && n < 56) { "e2eeid: invalid recovery key" }
            n++
            acc = (acc shl 5) or v.toLong()
            bits += 5
            if (bits >= 8) {
                bits -= 8
                raw.write(((acc ushr bits) and 0xFFL).toInt())
            }
        }
        val bytes = raw.toByteArray()
        require(n == 56 && bytes.size == 35 && bytes[0] == 1.toByte()) { "e2eeid: invalid recovery key" }
        val key = bytes.copyOfRange(1, 33)
        val expected = recoveryChecksum(key)
        require(MessageDigest.isEqual(expected, bytes.copyOfRange(33, 35))) { "e2eeid: invalid recovery key" }
        return key
    }

    // --- Symmetric HKDF + AES-256-GCM ---

    private fun hkdfSha256(secret: ByteArray, info: String): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(secret, null, utf8(info)))
        val key = ByteArray(32)
        gen.generateBytes(key, 0, key.size)
        return key
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun sealSym(secret: ByteArray, info: String, aad: ByteArray, plaintext: ByteArray): ByteArray {
        require(secret.size >= SECRET_BYTES) { "e2eeid: cannot open" }
        val key = hkdfSha256(secret, info)
        val nonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        val out = ByteArray(1 + NONCE_BYTES + ct.size)
        out[0] = WRAP_VERSION
        System.arraycopy(nonce, 0, out, 1, NONCE_BYTES)
        System.arraycopy(ct, 0, out, 1 + NONCE_BYTES, ct.size)
        return out
    }

    private fun openSym(secret: ByteArray, info: String, aad: ByteArray, sealed: ByteArray): ByteArray {
        require(secret.size >= SECRET_BYTES && sealed.size >= 1 + NONCE_BYTES + 16 && sealed[0] == WRAP_VERSION) {
            "e2eeid: cannot open"
        }
        val key = hkdfSha256(secret, info)
        val nonce = sealed.copyOfRange(1, 1 + NONCE_BYTES)
        val ct = sealed.copyOfRange(1 + NONCE_BYTES, sealed.size)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            cipher.doFinal(ct)
        } catch (_: Exception) {
            throw IllegalArgumentException("e2eeid: cannot open")
        }
    }

    private fun recoveryLabel(purpose: String): String = when (purpose) {
        "master-key" -> LABEL_RECOVERY_MASTER_KEY
        "backup-key" -> LABEL_RECOVERY_BACKUP_KEY
        else -> throw IllegalArgumentException("e2eeid: cannot open")
    }

    fun wrapRecovery(recoveryKey: ByteArray, purpose: String, tenantId: String, userId: String, seed: ByteArray): ByteArray {
        val label = recoveryLabel(purpose)
        return sealSym(recoveryKey, label, fields(utf8(LABEL_RECOVERY), utf8(label), utf8(tenantId), utf8(userId)), seed)
    }

    fun unwrapRecovery(recoveryKey: ByteArray, purpose: String, tenantId: String, userId: String, wrapped: ByteArray): ByteArray {
        val label = recoveryLabel(purpose)
        return openSym(recoveryKey, label, fields(utf8(LABEL_RECOVERY), utf8(label), utf8(tenantId), utf8(userId)), wrapped)
    }

    // --- Pinned identities ---

    private fun pinsAad(tenantId: String, userId: String, counter: Long): ByteArray =
        fields(utf8(LABEL_PINS), utf8(tenantId), utf8(userId), utf8(counter.toString()))

    fun sealPins(masterSeed: ByteArray, tenantId: String, userId: String, counter: Long, pins: ByteArray): ByteArray =
        sealSym(masterSeed, LABEL_PINS, pinsAad(tenantId, userId, counter), pins)

    fun openPins(masterSeed: ByteArray, tenantId: String, userId: String, counter: Long, sealed: ByteArray): ByteArray =
        openSym(masterSeed, LABEL_PINS, pinsAad(tenantId, userId, counter), sealed)

    // --- Key backup ---

    private fun backupMac(masterSeed: ByteArray, entry: BackupEntry, session: ByteArray): ByteArray {
        require(masterSeed.size == MASTER_SEED_BYTES) { "e2eeid: cannot open" }
        val k = hkdfSha256(masterSeed, LABEL_BACKUP_MAC)
        return hmacSha256(k, fields(entry.encodeFields(), session))
    }

    fun sealBackup(pub: XWing.PublicKey, masterSeed: ByteArray, entry: BackupEntry, session: ByteArray): ByteArray {
        val mac = backupMac(masterSeed, entry, session)
        return XWing.seal(pub, utf8(INFO_BACKUP), entry.encodeFields(), fields(session, mac))
    }

    fun openBackup(priv: XWing.PrivateKey, masterSeed: ByteArray, entry: BackupEntry, sealed: ByteArray): ByteArray {
        val out = XWing.open(priv, utf8(INFO_BACKUP), entry.encodeFields(), sealed)
        require(out.size >= 4 + 4 + 32) { "e2eeid: cannot open" }
        val buf = ByteBuffer.wrap(out)
        val n = buf.int
        require(n >= 0 && n == out.size - 8 - 32) { "e2eeid: cannot open" }
        val session = out.copyOfRange(4, 4 + n)
        val macLen = ByteBuffer.wrap(out, 4 + n, 4).int
        require(macLen == 32) { "e2eeid: cannot open" }
        val mac = out.copyOfRange(8 + n, out.size)
        val want = backupMac(masterSeed, entry, session)
        require(MessageDigest.isEqual(mac, want)) { "e2eeid: cannot open" }
        return session
    }

    // --- Room keys (E7) ---

    data class RoomKeyRef(
        val senderUser: String,
        val senderDevice: String,
        val senderKey: String,
        val recipientUser: String,
        val recipientDevice: String,
        val roomId: String,
        val sessionId: String,
    ) {
        fun info(): ByteArray =
            utf8("$INFO_ROOM_KEY\u0000") + fields(
                utf8(senderUser),
                utf8(senderDevice),
                utf8(senderKey),
                utf8(recipientUser),
                utf8(recipientDevice),
                utf8(roomId),
                utf8(sessionId),
            )
    }

    fun sealRoomKey(pub: XWing.PublicKey, ref: RoomKeyRef, sessionKey: ByteArray): ByteArray =
        XWing.seal(pub, ref.info(), null, sessionKey)

    fun openRoomKey(priv: XWing.PrivateKey, ref: RoomKeyRef, sealed: ByteArray): ByteArray =
        XWing.open(priv, ref.info(), null, sealed)

    // --- Call keys (E6 / KM-1) ---

    data class CallKeyRef(
        val senderUser: String,
        val senderDevice: String,
        val senderKey: String,
        val recipientUser: String,
        val recipientDevice: String,
        val roomId: String,
        val callId: String,
        val generation: String,
    ) {
        fun info(): ByteArray =
            utf8("$INFO_CALL_KEY\u0000") + fields(
                utf8(senderUser),
                utf8(senderDevice),
                utf8(senderKey),
                utf8(recipientUser),
                utf8(recipientDevice),
                utf8(roomId),
                utf8(callId),
                utf8(generation),
            )
    }

    fun sealCallKey(pub: XWing.PublicKey, ref: CallKeyRef, key: ByteArray): ByteArray =
        XWing.seal(pub, ref.info(), null, key)

    fun openCallKey(priv: XWing.PrivateKey, ref: CallKeyRef, sealed: ByteArray): ByteArray =
        XWing.open(priv, ref.info(), null, sealed)

    // --- QR verification and secret transfer ---

    data class QrCode(
        val pairingId: ByteArray,
        val secret: ByteArray,
        val fingerprint: ByteArray,
    ) {
        fun toBytes(): ByteArray {
            require(
                pairingId.size == PAIRING_ID_BYTES &&
                    secret.size == SECRET_BYTES &&
                    fingerprint.size == FINGERPRINT_BYTES,
            ) { "e2eeid: invalid verification code" }
            val out = ByteArray(1 + PAIRING_ID_BYTES + SECRET_BYTES + FINGERPRINT_BYTES)
            out[0] = QR_VERSION
            System.arraycopy(pairingId, 0, out, 1, PAIRING_ID_BYTES)
            System.arraycopy(secret, 0, out, 1 + PAIRING_ID_BYTES, SECRET_BYTES)
            System.arraycopy(fingerprint, 0, out, 1 + PAIRING_ID_BYTES + SECRET_BYTES, FINGERPRINT_BYTES)
            return out
        }

        companion object {
            fun parse(bytes: ByteArray): QrCode {
                require(
                    bytes.size == 1 + PAIRING_ID_BYTES + SECRET_BYTES + FINGERPRINT_BYTES &&
                        bytes[0] == QR_VERSION,
                ) { "e2eeid: invalid verification code" }
                return QrCode(
                    pairingId = bytes.copyOfRange(1, 17),
                    secret = bytes.copyOfRange(17, 49),
                    fingerprint = bytes.copyOfRange(49, 81),
                )
            }
        }
    }

    private fun transferAad(pairingId: String, verifiedDevice: String, newDevice: String): ByteArray =
        fields(utf8(INFO_QR_TRANSFER), utf8(pairingId), utf8(verifiedDevice), utf8(newDevice))

    fun comparisonCode(secret: ByteArray, pairingId: String, newDevice: String, ephemeralPub: ByteArray): String {
        require(secret.size == SECRET_BYTES && newDevice.isNotEmpty()) { "e2eeid: invalid verification code" }
        val mac = hmacSha256(secret, fields(utf8(LABEL_QR_CODE), utf8(pairingId), utf8(newDevice), ephemeralPub))
        val u32 = ByteBuffer.wrap(mac, 0, 4).int.toLong() and 0xFFFF_FFFFL
        val code = (u32 % 1_000_000L).toString()
        return code.padStart(6, '0')
    }

    fun sealTransfer(
        ephemeral: XWing.PublicKey,
        secret: ByteArray,
        pairingId: String,
        verifiedDevice: String,
        newDevice: String,
        keys: ByteArray,
    ): ByteArray {
        val aad = transferAad(pairingId, verifiedDevice, newDevice)
        val inner = sealSym(secret, INFO_QR_INNER, aad, keys)
        return XWing.seal(ephemeral, utf8(INFO_QR_TRANSFER), aad, inner)
    }

    fun openTransfer(
        ephemeral: XWing.PrivateKey,
        secret: ByteArray,
        pairingId: String,
        verifiedDevice: String,
        newDevice: String,
        sealed: ByteArray,
    ): ByteArray {
        val aad = transferAad(pairingId, verifiedDevice, newDevice)
        val inner = XWing.open(ephemeral, utf8(INFO_QR_TRANSFER), aad, sealed)
        return openSym(secret, INFO_QR_INNER, aad, inner)
    }

    fun encodeTransferKeys(masterSeed: ByteArray, backupSeed: ByteArray): ByteArray {
        require(masterSeed.size == MASTER_SEED_BYTES && backupSeed.size == XWing.SEED_BYTES) {
            "e2eeid: invalid transfer seeds"
        }
        return fields(masterSeed, backupSeed)
    }

    fun decodeTransferKeys(bytes: ByteArray): Pair<ByteArray, ByteArray> {
        val expected = 8 + MASTER_SEED_BYTES + XWing.SEED_BYTES
        require(bytes.size == expected) { "e2eeid: cannot open" }
        val mLen = ByteBuffer.wrap(bytes, 0, 4).int
        val bLen = ByteBuffer.wrap(bytes, 4 + MASTER_SEED_BYTES, 4).int
        require(mLen == MASTER_SEED_BYTES && bLen == XWing.SEED_BYTES) { "e2eeid: cannot open" }
        return bytes.copyOfRange(4, 4 + MASTER_SEED_BYTES) to
            bytes.copyOfRange(8 + MASTER_SEED_BYTES, expected)
    }
}

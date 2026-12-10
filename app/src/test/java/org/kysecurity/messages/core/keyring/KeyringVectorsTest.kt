package org.kysecurity.messages.core.keyring

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.crypto.XWing
import java.nio.charset.StandardCharsets

/**
 * Hard vectors gate (`0a` / `1b`): validates Kotlin + BouncyCastle 1.87 byte-for-byte against:
 * - `ky-primitives/keyringhandoff/testdata/vectors.json`
 * - `ky-primitives/xwing/testdata/vectors.json`
 * - `KyIdentity-server/internal/api/testdata/keyring_xwing.json`
 */
class KeyringVectorsTest {
    private fun loadJsonResource(name: String): JSONObject {
        val stream = requireNotNull(javaClass.classLoader?.getResourceAsStream("keyring/$name")) {
            "Missing test resource keyring/$name"
        }
        return JSONObject(stream.readBytes().toString(StandardCharsets.UTF_8))
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex length: ${hex.length}" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun canonicalTranscriptVectorsMatchByteForByte() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("canonical_transcripts")
        assertTrue(cases.length() >= 4)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val rawParts = c.getJSONArray("parts")
            val parts = List(rawParts.length()) { idx -> rawParts.get(idx) }
            val actual = CanonicalTranscript.marshal(parts)
            assertEquals("canonical_transcripts[$name]", c.getString("expected_utf8_hex"), bytesToHex(actual))
        }
    }

    @Test
    fun invalidLoneSurrogateTranscriptsAreRejected() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("invalid_transcripts")
        assertEquals(4, cases.length())
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val units: JSONArray = c.getJSONArray("utf16_code_units")
            val chars = CharArray(units.length()) { idx -> units.getInt(idx).toChar() }
            val bad = String(chars)
            val ex = assertThrows("Expected rejection for $name", KeyringException::class.java) {
                CanonicalTranscript.marshal(listOf("ky-keyring/1", bad))
            }
            assertEquals("invalid_transcripts[$name]", KeyringErrorCode.INVALID_TRANSCRIPT, ex.code)
        }
    }

    @Test
    fun deriveSecretVectorsMatchWebParity() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("derive_secret")
        assertTrue(cases.length() >= 2)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val subkey = hexToBytes(c.getString("subkey_hex"))
            val app = c.getString("app")
            val orgId = c.getString("org_id")
            val userId = c.getString("user_id")
            val purpose = c.getString("purpose")
            val kv = c.getInt("key_version")

            val info = KeyringProtocol.wrapInfo(app, orgId, userId, purpose, kv)
            assertEquals("info[$purpose]", c.getString("info_hex"), bytesToHex(info))

            val derived = KeyringProtocol.deriveSecret(subkey, app, orgId, userId, purpose, kv)
            assertEquals("derived[$purpose]", c.getString("expected_hex"), bytesToHex(derived))
        }

        // Also check deriveChatWrapSecrets matches both master & backup vectors directly.
        val first = cases.getJSONObject(0)
        val second = cases.getJSONObject(1)
        val subkey = hexToBytes(first.getString("subkey_hex"))
        val chatSecrets = KeyringProtocol.deriveChatWrapSecrets(
            subkey = subkey,
            orgId = first.getString("org_id"),
            userId = first.getString("user_id"),
            keyVersion = first.getInt("key_version"),
        )
        try {
            assertEquals(first.getString("expected_hex"), bytesToHex(chatSecrets.master))
            assertEquals(second.getString("expected_hex"), bytesToHex(chatSecrets.backup))
        } finally {
            chatSecrets.wipe()
        }
    }

    @Test
    fun handoffXWingVectorsOpenAndRejectTampering() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("handoff_xwing")
        assertTrue(cases.length() >= 2)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val b = c.getJSONObject("binding")
            val binding = KeyringBinding(
                handoffExpected = b.getBoolean("handoff_expected"),
                issuer = b.getString("issuer"),
                orgId = b.getString("org_id"),
                userId = b.getString("user_id"),
                clientId = b.getString("client_id"),
                redirectUri = b.getString("redirect_uri"),
                code = b.getString("code"),
                nonce = b.getString("nonce"),
                keyringPk = b.getString("keyring_pk"),
            )
            val kv = c.getInt("key_version")
            val rv = c.getString("keyring_version")
            val (info, aad) = CanonicalTranscript.handoffTranscript(binding, kv, rv)
            assertEquals("aad[$name]", c.getString("aad_hex"), bytesToHex(aad))
            assertEquals("info[$name]", c.getString("info_hex"), bytesToHex(info))

            val seed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("seed")))
            val expectedSubkey = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("subkey")))
            val sealed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("sealed")))
            val tampered = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("tampered_sealed")))

            val opened = KeyringProtocol.openHandoffPacket(
                seed = seed,
                binding = binding,
                fragment = HandoffFragment(
                    kh = sealed,
                    khPk = c.getString("sender_key"),
                    keyVersion = kv,
                    keyringVersion = rv,
                ),
                expectedIssuer = binding.issuer,
                expectedClientId = binding.clientId,
                expectedRedirectUri = binding.redirectUri,
                expectedKeyringPk = binding.keyringPk,
            )
            assertArrayEquals("subkey[$name]", expectedSubkey, opened)

            val ex = assertThrows("tampered[$name]", KeyringException::class.java) {
                KeyringProtocol.openHandoffPacket(
                    seed = seed,
                    binding = binding,
                    fragment = HandoffFragment(
                        kh = tampered,
                        khPk = c.getString("sender_key"),
                        keyVersion = kv,
                        keyringVersion = rv,
                    ),
                    expectedIssuer = binding.issuer,
                    expectedClientId = binding.clientId,
                    expectedRedirectUri = binding.redirectUri,
                    expectedKeyringPk = binding.keyringPk,
                )
            }
            assertEquals(KeyringErrorCode.DECRYPT_FAILED, ex.code)
        }
    }

    @Test
    fun keyringV1EnvelopesOpenAcrossAllProducts() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("keyring_v1_envelopes")
        assertTrue(cases.length() >= 3)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val app = c.getString("app")
            val pt = KeyringProtocol.openKeyringV1(
                subkey = hexToBytes(c.getString("subkey_hex")),
                app = app,
                orgId = c.getString("org_id"),
                userId = c.getString("user_id"),
                purpose = c.getString("purpose"),
                envelope = hexToBytes(c.getString("envelope_hex")),
            )
            assertEquals("keyring_v1[$app]", c.getString("plaintext_hex"), bytesToHex(pt))
        }
    }

    @Test
    fun xWingPrimitivesVectorsPassAllValidAndRejectAllInvalid() {
        val root = loadJsonResource("xwing-vectors.json")
        val seed = hexToBytes(root.getString("seed"))
        val priv = XWing.fromSeed(seed)
        assertEquals(root.getString("public_key"), bytesToHex(priv.publicKey.bytes))
        assertEquals(root.getString("id"), priv.publicKey.id)

        val valid = root.getJSONArray("valid")
        assertEquals(3, valid.length())
        for (i in 0 until valid.length()) {
            val v = valid.getJSONObject(i)
            val opened = XWing.open(
                privateKey = priv,
                info = hexToBytes(v.getString("info")),
                aad = hexToBytes(v.getString("aad")),
                sealed = hexToBytes(v.getString("sealed")),
            )
            assertEquals("xwing.valid[${v.getString("name")}]", v.getString("msg"), bytesToHex(opened))
        }

        val invalid = root.getJSONArray("invalid")
        assertEquals(7, invalid.length())
        for (i in 0 until invalid.length()) {
            val v = invalid.getJSONObject(i)
            assertThrows("xwing.invalid[${v.getString("name")}]", Exception::class.java) {
                XWing.open(
                    privateKey = priv,
                    info = hexToBytes(v.getString("info")),
                    aad = hexToBytes(v.getString("aad")),
                    sealed = hexToBytes(v.getString("sealed")),
                )
            }
        }
    }

    @Test
    fun kyIdentityKeyringXWingFixtureVectorsOpenCleanly() {
        val root = loadJsonResource("keyring_xwing.json")
        val seed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(root.getString("seed")))
        val expectedMsg = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(root.getString("msg")))
        val h = root.getJSONObject("handoff")
        val hCtx = h.getJSONObject("context")
        val binding = KeyringBinding(
            handoffExpected = true,
            issuer = hCtx.getString("issuer"),
            orgId = hCtx.getString("org_id"),
            userId = hCtx.getString("user_id"),
            clientId = h.getString("client"),
            redirectUri = h.getString("redirect_uri"),
            code = h.getString("code"),
            nonce = h.getString("nonce"),
            keyringPk = h.getString("recipient_key"),
        )
        val kv = h.getInt("version")
        val rv = hCtx.getString("keyring_version")

        // Browser-sealed handoff payload & Go-sealed handoff payload.
        for (field in listOf("payload", "go_payload")) {
            val obj = root.getJSONObject(field)
            val opened = KeyringProtocol.openHandoffPacket(
                seed = seed,
                binding = binding,
                fragment = HandoffFragment(
                    kh = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(obj.getString("sealed"))),
                    khPk = obj.getString("sender_key"),
                    keyVersion = kv,
                    keyringVersion = rv,
                ),
                expectedIssuer = binding.issuer,
                expectedClientId = binding.clientId,
                expectedRedirectUri = binding.redirectUri,
                expectedKeyringPk = binding.keyringPk,
            )
            assertArrayEquals("keyring_xwing.$field", expectedMsg, opened)
        }

        // Native special characters vector.
        val nsc = root.getJSONObject("native_special_chars")
        val nCtx = nsc.getJSONObject("context")
        val nH = nsc.getJSONObject("handoff")
        val nBinding = KeyringBinding(
            handoffExpected = true,
            issuer = nCtx.getString("issuer"),
            orgId = nCtx.getString("org_id"),
            userId = nCtx.getString("user_id"),
            clientId = nH.getString("client"),
            redirectUri = nH.getString("redirect_uri"),
            code = nH.getString("code"),
            nonce = nH.getString("nonce"),
            keyringPk = nH.getString("recipient_key"),
        )
        val nSeed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(nsc.getString("seed")))
        val nMsg = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(nsc.getString("msg")))
        val nPayload = nsc.getJSONObject("payload")
        val nOpened = KeyringProtocol.openHandoffPacket(
            seed = nSeed,
            binding = nBinding,
            fragment = HandoffFragment(
                kh = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(nPayload.getString("sealed"))),
                khPk = nPayload.getString("sender_key"),
                keyVersion = nH.getInt("version"),
                keyringVersion = nCtx.getString("keyring_version"),
            ),
            expectedIssuer = nBinding.issuer,
            expectedClientId = nBinding.clientId,
            expectedRedirectUri = nBinding.redirectUri,
            expectedKeyringPk = nBinding.keyringPk,
        )
        assertArrayEquals("native_special_chars", nMsg, nOpened)
    }
}

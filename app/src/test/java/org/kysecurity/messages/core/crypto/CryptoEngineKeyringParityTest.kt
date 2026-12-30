package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.kysecurity.messages.keyring.ChatKeyringCrypto
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope

/**
 * Verifies Chat Wave 3 option (b) web parity: HKDF-SHA-256 `app="messages"`, `purpose="master"`
 * and `"backup"` under KyIdentity's `(orgId, sub)` passed directly into `E2eeId.wrapRecovery` /
 * `E2eeId.unwrapRecovery` under Chat's `(tenantId, localUserId)`.
 */
class CryptoEngineKeyringParityTest {
    private class InMemoryCryptoStorage : CryptoStorage {
        private val key = ByteArray(32) { (it + 1).toByte() }
        private var snap = CryptoSnapshot()
        private val seen = LinkedHashMap<String, String>()

        override fun pickleKey(): ByteArray = key.copyOf()
        override fun load(): CryptoSnapshot = snap
        override fun save(snapshot: CryptoSnapshot) { snap = snapshot }
        override fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) {
            change(snap)
            if (snap !== snapshot) change(snapshot)
        }
        override fun isCurrent(snapshot: CryptoSnapshot) = true
        override fun seenOwner(slot: String): String? = seen[slot]
        override fun shownVersion(key: String): MessageVersion? = null
        override fun recordShown(slot: String, messageId: String, key: String?, version: MessageVersion?) { seen[slot] = messageId }
        override fun clear() {
            snap = CryptoSnapshot()
            seen.clear()
        }
    }

    @Test
    fun keyringSetupAndRestoreMatchWebFormatAndRejectWrongSubkey() {
        val server = CryptoEngineInteropTest.FakeKeyServer(tenantId = "chat-tenant-9")
        val subkey = ByteArray(32) { (0x40 + it).toByte() }
        val secrets = KeyringProtocol.deriveChatWrapSecrets(
            subkey = subkey,
            orgId = "kyid-org-krotri",
            userId = "kyid-sub-alice",
            keyVersion = 1,
        )

        val deviceA = CryptoEngine.open(
            userId = "chat-user-alice",
            server = server.clientFor("chat-user-alice"),
            storage = InMemoryCryptoStorage(),
            publish = true,
        )
        try {
            val setup = deviceA.setupIdentityWithKeyring(
                masterSecret = secrets.master,
                backupSecret = secrets.backup,
                reset = false,
            )
            assertEquals(IdentityState.VERIFIED, deviceA.identityStatus().state)
            val uploaded = server.masterFor("chat-user-alice")
            assertNotNull(uploaded)

            // Verify web-format unwrap directly via E2eeId.unwrapRecovery using Chat's (tenantId, localUserId).
            val unwrappedMaster = E2eeId.unwrapRecovery(
                recoveryKey = secrets.master,
                purpose = "master-key",
                tenantId = "chat-tenant-9",
                userId = "chat-user-alice",
                wrapped = E2eeId.decodeBase64(uploaded!!.wrappedMasterKey),
            )
            assertEquals(E2eeId.MASTER_SEED_BYTES, unwrappedMaster.size)
            unwrappedMaster.fill(0)

            val unwrappedBackup = E2eeId.unwrapRecovery(
                recoveryKey = secrets.backup,
                purpose = "backup-key",
                tenantId = "chat-tenant-9",
                userId = "chat-user-alice",
                wrapped = E2eeId.decodeBase64(uploaded.wrappedBackupKey),
            )
            assertEquals(XWing.SEED_BYTES, unwrappedBackup.size)
            unwrappedBackup.fill(0)

            // Second device restores silently using the same keyring subkey.
            val deviceB = CryptoEngine.open(
                userId = "chat-user-alice",
                server = server.clientFor("chat-user-alice"),
                storage = InMemoryCryptoStorage(),
                publish = true,
            )
            try {
                assertEquals(IdentityState.UNVERIFIED, deviceB.identityStatus().state)
                deviceB.restoreWithKeyring(
                    masterSecret = secrets.master,
                    backupSecret = secrets.backup,
                )
                assertEquals(IdentityState.VERIFIED, deviceB.identityStatus().state)
                assertEquals(setup.fingerprintHex, deviceB.identityStatus().fingerprintHex)
            } finally {
                deviceB.close()
            }

            // Wrong subkey fails AEAD unwrap without overwriting server master key.
            val wrongSecrets = KeyringProtocol.deriveChatWrapSecrets(
                subkey = ByteArray(32) { (0x99).toByte() },
                orgId = "kyid-org-krotri",
                userId = "kyid-sub-alice",
                keyVersion = 1,
            )
            val deviceC = CryptoEngine.open(
                userId = "chat-user-alice",
                server = server.clientFor("chat-user-alice"),
                storage = InMemoryCryptoStorage(),
                publish = true,
            )
            try {
                assertThrows(LegacyKeyIdentityException::class.java) {
                    deviceC.restoreWithKeyring(wrongSecrets.master, wrongSecrets.backup)
                }
                assertEquals(uploaded.version, server.masterFor("chat-user-alice")!!.version)
            } finally {
                wrongSecrets.wipe()
                deviceC.close()
            }
        } finally {
            secrets.wipe()
            deviceA.close()
        }
    }

    @Test
    fun legacyRecoveryIdentityFailsClosedEvenWhenLocallyVerifiedAndNeverResets() {
        val server = CryptoEngineInteropTest.FakeKeyServer(tenantId = "chat-tenant-legacy")
        val subkey = ByteArray(32) { (0x55 + it).toByte() }
        val scope = KeyringSubkeyScope(
            issuer = "https://id.krotri.app",
            orgId = "kyid-org-krotri",
            userId = "kyid-sub-legacy",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )

        val legacyDevice = CryptoEngine.open(
            userId = "chat-user-legacy",
            server = server.clientFor("chat-user-legacy"),
            storage = InMemoryCryptoStorage(),
            publish = true,
        )
        try {
            // Pre-keyring legacy recovery-key setup: locally VERIFIED on this device.
            val legacySetup = legacyDevice.setupIdentity(reset = false)
            assertEquals(IdentityState.VERIFIED, legacyDevice.identityStatus().state)
            val originalMaster = server.masterFor("chat-user-legacy")!!
            assertEquals(1L, originalMaster.version)

            // Spec #422 D2: locally VERIFIED legacy identity MUST NOT bypass keyring-envelope
            // verification — fails closed with LegacyKeyIdentityException and never overwrites.
            assertThrows(LegacyKeyIdentityException::class.java) {
                ChatKeyringCrypto.unlockOrProvision(legacyDevice, scope, subkey) { error("not asked") }
            }
            assertEquals(IdentityState.VERIFIED, legacyDevice.identityStatus().state)
            assertEquals(legacySetup.fingerprintHex, legacyDevice.identityStatus().fingerprintHex)
            assertEquals(1L, server.masterFor("chat-user-legacy")!!.version)
            assertEquals(originalMaster.masterKey, server.masterFor("chat-user-legacy")!!.masterKey)

            // Fresh second device on the same legacy account (UNVERIFIED) also fails closed with
            // LegacyKeyIdentityException without overwriting server master key.
            val secondDevice = CryptoEngine.open(
                userId = "chat-user-legacy",
                server = server.clientFor("chat-user-legacy"),
                storage = InMemoryCryptoStorage(),
                publish = true,
            )
            try {
                assertEquals(IdentityState.UNVERIFIED, secondDevice.identityStatus().state)
                assertThrows(LegacyKeyIdentityException::class.java) {
                    ChatKeyringCrypto.unlockOrProvision(secondDevice, scope, subkey) { error("not asked") }
                }
                assertEquals(1L, server.masterFor("chat-user-legacy")!!.version)
                assertEquals(originalMaster.masterKey, server.masterFor("chat-user-legacy")!!.masterKey)
            } finally {
                secondDevice.close()
            }
        } finally {
            legacyDevice.close()
        }

        // Control: a genuine keyring-wrapped identity passes verifyKeyringEnvelope when locally VERIFIED.
        val keyringDevice = CryptoEngine.open(
            userId = "chat-user-keyring",
            server = server.clientFor("chat-user-keyring"),
            storage = InMemoryCryptoStorage(),
            publish = true,
        )
        try {
            assertEquals(0, ChatKeyringCrypto.unlockOrProvision(keyringDevice, scope, subkey) { false })
            assertEquals(IdentityState.VERIFIED, keyringDevice.identityStatus().state)
            // Re-running on VERIFIED verifies the remote keyring envelope and succeeds.
            assertEquals(0, ChatKeyringCrypto.unlockOrProvision(keyringDevice, scope, subkey) { error("not asked") })
        } finally {
            keyringDevice.close()
        }
    }
}

package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.kysecurity.messages.core.keyring.KeyringProtocol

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
        override fun seenOwner(slot: String): String? = seen[slot]
        override fun recordSeenOwner(slot: String, messageId: String) { seen[slot] = messageId }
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
                assertThrows(Exception::class.java) {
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
}

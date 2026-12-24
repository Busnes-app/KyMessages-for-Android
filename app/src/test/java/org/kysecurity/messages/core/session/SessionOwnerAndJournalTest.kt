package org.kysecurity.messages.core.session

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord
import org.kysecurity.messages.core.ring.PendingDeclineRow
import org.kysecurity.messages.core.ring.PurgeReport
import org.kysecurity.messages.core.ring.ReserveSlotResult
import org.kysecurity.messages.core.ring.RingAuthContext
import org.kysecurity.messages.core.ring.RingClaimResult
import org.kysecurity.messages.core.ring.RingController
import org.kysecurity.messages.core.ring.RingDeclineResult
import org.kysecurity.messages.core.ring.RingPlatformPort
import org.kysecurity.messages.core.ring.RingSlotRow
import org.kysecurity.messages.core.ring.RingSlotState
import org.kysecurity.messages.core.ring.RingStore
import org.kysecurity.messages.core.ring.RingWakePort
import org.kysecurity.messages.core.ring.TakeWakeResult
import org.kysecurity.messages.core.ring.WakeRow
import org.kysecurity.messages.core.ring.WakeSealer
import org.kysecurity.messages.core.ring.WakeState
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.SessionLoadResult
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class SessionOwnerAndJournalTest {
    private lateinit var tempDir: File

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("kymessages-session-journal-test").toFile()
    }

    @After
    fun tearDown() {
        tempDir.deleteRecursively()
    }

    private fun sampleAccount(
        origin: String = "https://chat.example.test",
        userId: String = "u-1",
        sessionId: String = "sid-1",
        storageNamespace: String = "",
        hostedKeyring: Boolean = false,
        keyringClassified: Boolean = true,
        reauthRequired: Boolean = false,
    ) = StoredAccount(
        origin = origin,
        pin = null,
        authMode = AuthMode.SESSION,
        userId = userId,
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "",
        sessionToken = "tok-$sessionId",
        deviceName = "Android",
        hostedKeyring = hostedKeyring,
        keyringClassified = keyringClassified,
        reauthRequired = reauthRequired,
        sessionId = sessionId,
        storageNamespace = storageNamespace,
    )

    private fun seedStores(
        origin: String,
        userId: String,
        storageNamespace: String = "",
        aliases: MutableSet<String>,
    ): List<File> {
        val e2eeDir = File(tempDir, "e2ee").apply { mkdirs() }
        val e2eePrefix = AndroidCryptoStorage.filePrefix(origin, userId, storageNamespace)
        val chatRoot = File(tempDir, "chat").apply { mkdirs() }
        val chatDirName = AndroidChatStorage.dirName(origin, userId, storageNamespace)
        val chatDir = File(chatRoot, chatDirName).apply { mkdirs() }
        val files = listOf(
            File(e2eeDir, "$e2eePrefix.state.sealed"),
            File(e2eeDir, "$e2eePrefix.picklekey.sealed"),
            File(e2eeDir, "$e2eePrefix.seen.log"),
            File(chatDir, "meta.sealed"),
            File(chatDir, "room_1.sealed"),
            File(chatRoot, "$chatDirName.chat.sealed"),
        )
        files.forEach { it.writeText("ciphertext") }
        aliases += AndroidCryptoStorage.keyAlias(origin, userId, storageNamespace)
        aliases += AndroidChatStorage.keyAlias(origin, userId, storageNamespace)
        return files
    }

    /** [AccountSessionOwner.snapshot] changes only once something runs; what opens a thing asks the clock. */
    @Test
    fun aHostedSessionIsNotActiveOnceItsConfirmationRanOut() {
        for (hosted in listOf(true, false)) {
            val owner = AccountSessionOwner()
            var confirmed = true
            owner.hostedConfirmed = { confirmed }
            val account = sampleAccount(hostedKeyring = hosted)
            val epoch = owner.publishSession(account, AccessState.ACTIVE).accessEpoch
            fun open() = listOf(owner.current().isActive, owner.isActive(epoch), owner.isActiveFor(account.origin, account.userId))
            assertEquals(listOf(true, true, true), open())
            confirmed = false
            assertEquals(List(3) { !hosted }, open())
            assertEquals("the ring then waits for the server", if (hosted) AccessState.CLASSIFYING else AccessState.ACTIVE, owner.current().access)
        }
    }

    @Test
    fun strictClassifierMatchesKyMessagesNativeAndTreatsUnknownOrProxyAsOutage() {
        // Explicit server revocation
        assertEquals(
            ClassifiedAuthResponse.Revoked("session_revoked"),
            AuthResponseClassifier.classifyHttpError(401, "application/json; charset=utf-8", """{"code":"session_revoked","error":"Session revoked"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Revoked("device_revoked"),
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"code":"device_revoked","error":"Device revoked"}"""),
        )

        // Definite pause codes & exact server error strings
        assertEquals(
            ClassifiedAuthResponse.Pause("session_expired"),
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"code":"session_expired","error":"Session expired"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Pause("device_expired"),
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"code":"device_expired","error":"Device expired"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Pause(null),
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"error":"Authentication required"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Pause("org_not_active"),
            AuthResponseClassifier.classifyHttpError(403, "application/json", """{"code":"org_not_active","error":"Organization is suspended or inactive"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Pause("password_change_required"),
            AuthResponseClassifier.classifyHttpError(403, "application/json", """{"code":"password_change_required","error":"Password change required"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Pause(null),
            AuthResponseClassifier.classifyHttpError(403, "application/json", """{"error":"Organization is suspended or inactive"}"""),
        )

        // Route-level 403 -> NonSessionForbidden
        assertEquals(
            ClassifiedAuthResponse.NonSessionForbidden,
            AuthResponseClassifier.classifyHttpError(403, "application/json", """{"code":"no_shared_room","error":"No shared room"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.NonSessionForbidden,
            AuthResponseClassifier.classifyHttpError(403, "application/json", """{"error":"Moderator role required"}"""),
        )

        // Outages & unrecognized answers MUST NEVER pause or revoke
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(503, "application/json", """{"code":"unavailable","error":"Service temporarily unavailable"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"code":"token_expired","error":"Bot token expired"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"error":"proxy denied"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(401, "application/json", """{"error":"unauthorized"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(401, null, """{"code":"session_revoked"}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(401, "text/html", """<html><body>Captive Portal</body></html>"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyHttpError(403, "text/html", """<html><body>WAF Blocked</body></html>"""),
        )

        // /api/auth/me 200 classification
        assertEquals(
            ClassifiedAuthResponse.Pause(null),
            AuthResponseClassifier.classifyMe200("application/json", """{"authenticated":false}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyMe200("application/json", """{"authenticated":false,"user":{"id":"u-1"}}"""),
        )
        assertEquals(
            ClassifiedAuthResponse.Outage,
            AuthResponseClassifier.classifyMe200("text/html", """{"authenticated":false}"""),
        )
        assertNull(
            AuthResponseClassifier.classifyMe200("application/json", """{"authenticated":true,"user":{"id":"u-1"}}"""),
        )
    }

    @Test
    fun accessEpochSurvivesProfileRefreshAndModeNoticeAndAdvancesOnPauseResumeSwitchWipe() {
        val owner = AccountSessionOwner()
        val a1 = sampleAccount(sessionId = "sid-1")
        val s1 = owner.publishSession(a1, AccessState.ACTIVE)
        val e1 = s1.accessEpoch
        assertTrue(owner.isActive(e1))

        // Profile/token update and serverModeNotice MUST NOT bump accessEpoch.
        val updated = owner.updateAccountInPlace("sid-1") { it.copy(displayName = "Alice Updated") }
        assertNotNull(updated)
        assertEquals(e1, updated!!.accessEpoch)
        val noticed = owner.setServerModeNotice("sid-1", true)
        assertNotNull(noticed)
        assertEquals(e1, noticed!!.accessEpoch)
        assertTrue(owner.isActive(e1))

        // Pause advances epoch and invalidates pre-pause epoch & requests.
        val paused = owner.publishPaused("sid-1", a1.copy(reauthRequired = true))!!
        assertTrue(paused.accessEpoch > e1)
        assertFalse(owner.isActive(e1))
        assertFalse(owner.isRequestEpochCurrent("sid-1", e1))
        assertTrue(owner.isRequestEpochCurrent("sid-1", paused.accessEpoch))

        // Pre-pause resume attempt is rejected; current-epoch resume succeeds and advances epoch.
        assertNull(owner.publishResumedIfCurrent("sid-1", e1, a1))
        val resumed = owner.publishResumedIfCurrent("sid-1", paused.accessEpoch, a1)!!
        assertEquals(AccessState.ACTIVE, resumed.access)
        assertTrue(resumed.accessEpoch > paused.accessEpoch)

        // Switching to a new session prevents the old session's finishToNone from clearing it.
        val b = sampleAccount(userId = "u-2", sessionId = "sid-2")
        val sb = owner.publishSession(b, AccessState.ACTIVE)
        assertNull(owner.finishToNone("sid-1"))
        assertEquals("sid-2", owner.snapshot.value.sessionId)
        assertTrue(owner.isActive(sb.accessEpoch))
    }

    @Test
    fun wipeJournalCrashRecoveryAtEveryStageAndNeverDeletesOnIntended() = runBlocking {
        val origin = "https://chat.example.test"
        val userId = "u-crash"
        val sessionFile = File(tempDir, SessionStore.FILENAME)
        val journalFile = File(tempDir, WipeJournal.FILENAME)
        val store = SessionStore(
            file = sessionFile,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ -> s },
        )
        val journal = WipeJournal(journalFile)
        val aliases = mutableSetOf<String>()

        // Stage 1: crash after INTENDED -> startup drops INTENDED, deletes ZERO files/aliases, keeps session.
        val files1 = seedStores(origin, userId, "", aliases)
        val acct1 = sampleAccount(origin = origin, userId = userId, sessionId = "sid-intended")
        assertTrue(store.saveChecked(acct1))
        assertTrue(
            journal.recordIntended(
                WipeJournalEntry("sid-intended", origin, userId, "", false, WipeStage.INTENDED, "test", 100L),
            ),
        )
        val drain1 = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = {
                AndroidCryptoStorage.wipeVerifiedAt(tempDir, it.origin, it.userId, it.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases }) &&
                    AndroidChatStorage.wipeVerifiedAt(tempDir, it.origin, it.userId, it.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases })
            },
        )
        assertTrue(drain1 is WipeDrainResult.Completed && drain1.remainingCommitted.isEmpty())
        assertTrue("INTENDED must delete zero files", files1.all { it.exists() })
        assertEquals("INTENDED must delete zero aliases", 2, aliases.size)
        assertEquals("sid-intended", (store.loadResult() as SessionLoadResult.Loaded).account.sessionId)

        // Stage 2: crash after COMMITTED before session clear -> startup clears matching session, deletes files & aliases, removes entry.
        assertTrue(
            journal.recordIntended(
                WipeJournalEntry("sid-intended", origin, userId, "", false, WipeStage.INTENDED, "test", 101L),
            ),
        )
        assertTrue(journal.promoteToCommitted("sid-intended"))
        val drain2 = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = {
                AndroidCryptoStorage.wipeVerifiedAt(tempDir, it.origin, it.userId, it.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases }) &&
                    AndroidChatStorage.wipeVerifiedAt(tempDir, it.origin, it.userId, it.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases })
            },
        )
        assertTrue(drain2 is WipeDrainResult.Completed && drain2.remainingCommitted.isEmpty())
        assertTrue(store.loadResult() is SessionLoadResult.Empty)
        assertTrue("COMMITTED deletes all files", files1.none { it.exists() })
        assertTrue("COMMITTED deletes all Keystore aliases", aliases.isEmpty())
        assertTrue(journal.committedEntries().isEmpty())

        // Stage 3-5: crash after partial deletion (crypto gone, chat + aliases remain) with NO live
        // replacement session -> startup finishes deleting remaining chat files & aliases and removes entry!
        val files3 = seedStores(origin, userId, "", aliases)
        assertTrue(
            journal.recordIntended(
                WipeJournalEntry("sid-old", origin, userId, "", false, WipeStage.INTENDED, "test", 102L),
            ),
        )
        assertTrue(journal.promoteToCommitted("sid-old"))
        // Simulate crash halfway: crypto files deleted, chat files & aliases still present.
        files3.take(3).forEach { it.delete() }
        val drain3 = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = {
                AndroidCryptoStorage.wipeVerifiedAt(tempDir, it.origin, it.userId, it.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases }) &&
                    AndroidChatStorage.wipeVerifiedAt(tempDir, it.origin, it.userId, it.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases })
            },
            inspectStoredSession = {
                when (val peeked = store.peekResult()) {
                    SessionLoadResult.Empty -> StoredSessionCheck.Absent
                    is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                    is SessionLoadResult.Loaded -> StoredSessionCheck.Present(peeked.account.sessionId, AccountNamespaceKey.of(peeked.account))
                }
            },
        )
        assertTrue(drain3 is WipeDrainResult.Completed && drain3.remainingCommitted.isEmpty())
        assertTrue(files3.none { it.exists() })
        assertTrue(aliases.isEmpty())

        // Stage 6: Locked Keystore -> wipe verification returns false -> seals ONLY that account's namespace;
        // another account is NOT blocked; Retry after unlock completes and removes entry!
        val filesLocked = seedStores(origin, userId, "", aliases)
        val lockedAcct = sampleAccount(origin = origin, userId = userId, sessionId = "sid-locked")
        val owner = AccountSessionOwner()
        owner.publishSession(lockedAcct, AccessState.ACTIVE)
        val keystoreLocked = AtomicBoolean(true)
        val wipeFn: (WipeJournalEntry) -> Boolean = { entry ->
            if (keystoreLocked.get()) {
                false
            } else {
                AndroidCryptoStorage.wipeVerifiedAt(tempDir, entry.origin, entry.userId, entry.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases }) &&
                    AndroidChatStorage.wipeVerifiedAt(tempDir, entry.origin, entry.userId, entry.storageNamespace, { a -> aliases.remove(a) }, { a -> a in aliases })
            }
        }
        val firstTry = WipeJournalExecutor.executeJournaledWipe(
            owner = owner,
            journal = journal,
            entry = WipeJournalEntry("sid-locked", origin, userId, "", false, WipeStage.INTENDED, "revoked", 200L),
            teardownOutsideGate = {},
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = wipeFn,
        )
        assertFalse("locked keystore fails verification", firstTry)
        assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
        assertEquals(AccountNamespaceKey.of(origin, userId, ""), owner.snapshot.value.unverifiedWipeSealedAccount)
        assertEquals(1, journal.committedEntries().size)

        // Another user's sign-in pre-check is NOT blocked by u-crash's unverified wipe!
        assertTrue(
            WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = journal,
                key = AccountNamespaceKey.of(origin, "u-other", ""),
                wipeStoresVerified = wipeFn,
            ),
        )
        // Same user's sign-in pre-check IS blocked while Keystore is locked.
        assertFalse(
            WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = journal,
                key = AccountNamespaceKey.of(origin, userId, ""),
                wipeStoresVerified = wipeFn,
            ),
        )

        // Unlock Keystore and retry -> succeeds, deletes all files & aliases, clears journal!
        keystoreLocked.set(false)
        val retryDrain = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = wipeFn,
        )
        assertTrue(retryDrain is WipeDrainResult.Completed && retryDrain.remainingCommitted.isEmpty())
        assertTrue(filesLocked.none { it.exists() })
        assertTrue(aliases.isEmpty())
        assertTrue(journal.committedEntries().isEmpty())
    }

    @Test
    fun legacyInstallUpgradeKeepsExistingNamespaceForBothHostedAndOrdinaryAndNewHostedIsIsolated() {
        val origin = "https://chat.example.test"
        val aliases = mutableSetOf<String>()
        val ordinaryFiles = seedStores(origin, "u-ord", "", aliases)
        val legacyHostedFiles = seedStores(origin, "u-hosted-old", "", aliases)

        // Legacy ordinary session file with NO sessionId, NO keyringClassified, NO storageNamespace.
        val ordFile = File(tempDir, "ord_session.sealed")
        ordFile.writeText(
            """{"origin":"$origin","authMode":"SESSION","userId":"u-ord","username":"alice","displayName":"Alice","role":"user","sessionToken":"tok-ord","hostedKeyring":false}""",
        )
        val ordStore = SessionStore(ordFile, { p, _ -> p }, { s, _ -> s }, mintSessionId = { "minted-ord-1" })
        val ordLoaded = ordStore.loadResult { acct ->
            AndroidCryptoStorage.hasStoredData(tempDir, acct.origin, acct.userId, acct.storageNamespace) ||
                AndroidChatStorage.hasStoredData(tempDir, acct.origin, acct.userId, acct.storageNamespace)
        } as SessionLoadResult.Loaded
        assertTrue(ordLoaded.migrated)
        assertEquals("minted-ord-1", ordLoaded.account.sessionId)
        assertEquals("", ordLoaded.account.storageNamespace)
        assertTrue("offline legacy ordinary derives confirmed mode from disk", ordLoaded.account.keyringClassified)
        assertTrue(AndroidChatStorage.hasStoredData(tempDir, origin, "u-ord", ordLoaded.account.storageNamespace))

        // Legacy hosted session file with NO sessionId and NO storageNamespace -> keeps "" so old chats open!
        val hostedFile = File(tempDir, "hosted_session.sealed")
        hostedFile.writeText(
            """{"origin":"$origin","authMode":"SESSION","userId":"u-hosted-old","username":"bob","displayName":"Bob","role":"user","sessionToken":"tok-h","hostedKeyring":true}""",
        )
        val hostedStore = SessionStore(hostedFile, { p, _ -> p }, { s, _ -> s }, mintSessionId = { "minted-hosted-1" })
        val hostedLoaded = hostedStore.loadResult() as SessionLoadResult.Loaded
        assertTrue(hostedLoaded.migrated)
        assertEquals("minted-hosted-1", hostedLoaded.account.sessionId)
        assertEquals("", hostedLoaded.account.storageNamespace)
        assertTrue(AndroidChatStorage.hasStoredData(tempDir, origin, "u-hosted-old", hostedLoaded.account.storageNamespace))
        assertTrue(legacyHostedFiles.all { it.exists() })

        // Legacy load when saveChecked fails -> still returns Loaded and deletes NOTHING!
        val failingSaveStore = SessionStore(
            file = File(tempDir, "ro_session.sealed").apply {
                writeText("""{"origin":"$origin","authMode":"SESSION","userId":"u-ord","sessionToken":"tok-ro","hostedKeyring":false}""")
            },
            sealBytes = { _, _ -> throw IllegalStateException("disk full") },
            openBytes = { s, _ -> s },
            mintSessionId = { "minted-ro-1" },
        )
        val roLoaded = failingSaveStore.loadResult { true } as SessionLoadResult.Loaded
        assertEquals("minted-ro-1", roLoaded.account.sessionId)
        assertFalse("legacy migration reports persisted=false when saveChecked fails", roLoaded.persisted)
        assertTrue(ordinaryFiles.all { it.exists() })

        // New hosted namespace ("hosted") is completely isolated from ordinary ("") stores & aliases!
        val newHostedFiles = seedStores(origin, "u-ord", SessionStore.HOSTED_STORAGE_NAMESPACE, aliases)
        assertNotEquals(
            AndroidCryptoStorage.keyAlias(origin, "u-ord", ""),
            AndroidCryptoStorage.keyAlias(origin, "u-ord", SessionStore.HOSTED_STORAGE_NAMESPACE),
        )
        assertTrue(
            AndroidCryptoStorage.wipeVerifiedAt(tempDir, origin, "u-ord", SessionStore.HOSTED_STORAGE_NAMESPACE, { aliases.remove(it) }, { it in aliases }),
        )
        assertTrue(
            AndroidChatStorage.wipeVerifiedAt(tempDir, origin, "u-ord", SessionStore.HOSTED_STORAGE_NAMESPACE, { aliases.remove(it) }, { it in aliases }),
        )
        assertTrue("hosted namespace wiped", newHostedFiles.none { it.exists() })
        assertTrue("ordinary namespace files untouched", ordinaryFiles.all { it.exists() })
        assertTrue("ordinary crypto alias untouched", AndroidCryptoStorage.keyAlias(origin, "u-ord", "") in aliases)
        assertTrue("ordinary chat alias untouched", AndroidChatStorage.keyAlias(origin, "u-ord", "") in aliases)
    }

    @Test
    fun corruptSessionAndJournalFilesReturnUnreadableAndRenameAsideBeforeNewWrite() {
        val origin = "https://chat.example.test"
        val aliases = mutableSetOf<String>()
        val files = seedStores(origin, "u-corrupt", "", aliases)

        // Corrupt SessionStore
        val sessionFile = File(tempDir, SessionStore.FILENAME)
        sessionFile.writeBytes("corrupted-ciphertext".toByteArray(StandardCharsets.UTF_8))
        val sessionStore = SessionStore(
            file = sessionFile,
            sealBytes = { p, _ -> p },
            openBytes = { _, _ -> throw javax.crypto.AEADBadTagException("corrupt") },
        )
        assertTrue(sessionStore.loadResult() is SessionLoadResult.Unreadable)
        assertTrue("corrupt session deletes zero stores", files.all { it.exists() })
        val asideSession = sessionStore.setAsideCorrupt(nowMs = 12345L)
        assertNotNull(asideSession)
        assertTrue(asideSession!!.exists())
        assertFalse("original corrupt file moved aside before new write", sessionFile.exists())

        // Corrupt WipeJournal
        val journalFile = File(tempDir, WipeJournal.FILENAME)
        journalFile.writeText("{not-valid-json")
        val journal = WipeJournal(journalFile)
        assertTrue(journal.loadResult() is WipeJournalLoadResult.Unreadable)
        val drain = WipeJournalExecutor.drainOnStartup(journal, { true }, { true })
        assertTrue(drain is WipeDrainResult.JournalUnreadable)
        assertTrue("corrupt journal deletes zero stores", files.all { it.exists() })
        val asideJournal = journal.setAsideCorrupt(nowMs = 67890L)
        assertNotNull(asideJournal)
        assertTrue(asideJournal!!.exists())
        assertFalse("original corrupt journal moved aside before new write", journalFile.exists())
        assertTrue(journal.loadResult() is WipeJournalLoadResult.Loaded)
    }

    @Test
    fun removeEntryFailureAfterVerifiedWipeRefusesSameNamespaceSignInAndReportsRemainingOnStartup() = runBlocking {
        val origin = "https://chat.example.test"
        val userId = "u-full-disk"
        val journalFile = File(tempDir, WipeJournal.FILENAME)
        val allowJournalWrites = AtomicBoolean(true)
        val journal = WipeJournal(
            file = journalFile,
            writeAtomically = { target, bytes, _ ->
                if (!allowJournalWrites.get()) {
                    false
                } else {
                    target.parentFile?.mkdirs()
                    target.writeBytes(bytes)
                    true
                }
            },
        )
        val aliases = mutableSetOf<String>()
        val files = seedStores(origin, userId, "", aliases)
        val owner = AccountSessionOwner()
        owner.publishSession(sampleAccount(origin = origin, userId = userId, sessionId = "sid-full-1"), AccessState.ACTIVE)

        val wipeCalls = AtomicInteger(0)
        val wipeFn: (WipeJournalEntry) -> Boolean = { entry ->
            wipeCalls.incrementAndGet()
            val ok = AndroidCryptoStorage.wipeVerifiedAt(tempDir, entry.origin, entry.userId, entry.storageNamespace, { aliases.remove(it) }, { it in aliases }) &&
                AndroidChatStorage.wipeVerifiedAt(tempDir, entry.origin, entry.userId, entry.storageNamespace, { aliases.remove(it) }, { it in aliases })
            // Flip journal writes off right after wipe succeeds so removeEntry() fails!
            allowJournalWrites.set(false)
            ok
        }

        val wiped = WipeJournalExecutor.executeJournaledWipe(
            owner = owner,
            journal = journal,
            entry = WipeJournalEntry("sid-full-1", origin, userId, "", false, WipeStage.INTENDED, "revoked", 100L),
            teardownOutsideGate = {},
            clearSessionIfMatches = { true },
            wipeStoresVerified = wipeFn,
        )
        assertFalse("failed removeEntry must count as NOT done", wiped)
        assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
        assertEquals(AccountNamespaceKey.of(origin, userId, ""), owner.snapshot.value.unverifiedWipeSealedAccount)
        assertTrue(files.none { it.exists() })
        assertEquals(1, journal.committedEntries().size)

        // Same user trying to sign in while removeEntry still fails -> REFUSED!
        val cleanBeforeSignIn = WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
            journal = journal,
            key = AccountNamespaceKey.of(origin, userId, ""),
            wipeStoresVerified = { true },
        )
        assertFalse("sign-in for same namespace must be refused while removeEntry fails", cleanBeforeSignIn)
        assertEquals(1, journal.committedEntries().size)

        // drainOnStartup while removeEntry still fails -> reports entry as remaining!
        val drainWhileFull = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { true },
            wipeStoresVerified = { true },
        ) as WipeDrainResult.Completed
        assertEquals("drainOnStartup must report entry as remaining when removeEntry fails", 1, drainWhileFull.remainingCommitted.size)

        // Once disk space returns, removeEntry succeeds and namespace becomes clean!
        allowJournalWrites.set(true)
        assertTrue(
            WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = journal,
                key = AccountNamespaceKey.of(origin, userId, ""),
                wipeStoresVerified = { true },
            ),
        )
        assertTrue(journal.committedEntries().isEmpty())
    }

    @Test
    fun oldCommittedEntryWithNewLiveSessionInSameNamespaceDropsEntryWithoutDeletingStores() {
        val origin = "https://chat.example.test"
        val userId = "u-same-ns"
        val sessionFile = File(tempDir, SessionStore.FILENAME)
        val journalFile = File(tempDir, WipeJournal.FILENAME)
        val store = SessionStore(sessionFile, { p, _ -> p }, { s, _ -> s })
        val journal = WipeJournal(journalFile)
        val aliases = mutableSetOf<String>()
        val newSessionFiles = seedStores(origin, userId, "", aliases)

        // Live replacement session sid-new owns the namespace; stale COMMITTED sid-old is still in journal.
        assertTrue(store.saveChecked(sampleAccount(origin = origin, userId = userId, sessionId = "sid-new")))
        assertTrue(journal.recordIntended(WipeJournalEntry("sid-old", origin, userId, "", false, WipeStage.INTENDED, "revoked", 100L)))
        assertTrue(journal.promoteToCommitted("sid-old"))

        val wipeCalls = AtomicInteger(0)
        val inspect: () -> StoredSessionCheck = {
            when (val peeked = store.peekResult()) {
                SessionLoadResult.Empty -> StoredSessionCheck.Absent
                is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                is SessionLoadResult.Loaded -> StoredSessionCheck.Present(peeked.account.sessionId, AccountNamespaceKey.of(peeked.account))
            }
        }
        val drain = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = {
                wipeCalls.incrementAndGet()
                true
            },
            inspectStoredSession = inspect,
        ) as WipeDrainResult.Completed

        assertTrue("stale entry dropped cleanly", drain.remainingCommitted.isEmpty())
        assertTrue("journal is now empty", journal.committedEntries().isEmpty())
        assertEquals("wipe must NEVER run for a namespace owned by another live session", 0, wipeCalls.get())
        assertTrue("new session files completely untouched", newSessionFiles.all { it.exists() })
        assertEquals("new session Keystore aliases completely untouched", 2, aliases.size)
        assertEquals("sid-new", (store.peekResult() as SessionLoadResult.Loaded).account.sessionId)
    }

    @Test
    fun unreadableSessionFileWithCommittedEntryDeletesNothingAndPreservesEntryAndCorruptSession() {
        val origin = "https://chat.example.test"
        val userId = "u-unreadable"
        val sessionFile = File(tempDir, SessionStore.FILENAME)
        val journalFile = File(tempDir, WipeJournal.FILENAME)
        sessionFile.writeBytes("corrupt-session-bytes".toByteArray(StandardCharsets.UTF_8))
        val store = SessionStore(
            file = sessionFile,
            sealBytes = { p, _ -> p },
            openBytes = { _, _ -> throw javax.crypto.AEADBadTagException("corrupt") },
        )
        val journal = WipeJournal(journalFile)
        val aliases = mutableSetOf<String>()
        val files = seedStores(origin, userId, "", aliases)

        assertTrue(journal.recordIntended(WipeJournalEntry("sid-1", origin, userId, "", false, WipeStage.INTENDED, "revoked", 100L)))
        assertTrue(journal.promoteToCommitted("sid-1"))

        val wipeCalls = AtomicInteger(0)
        val inspect: () -> StoredSessionCheck = {
            when (val peeked = store.peekResult()) {
                SessionLoadResult.Empty -> StoredSessionCheck.Absent
                is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                is SessionLoadResult.Loaded -> StoredSessionCheck.Present(peeked.account.sessionId, AccountNamespaceKey.of(peeked.account))
            }
        }

        // clearIfSessionMatches must also refuse to delete an unreadable session file.
        assertFalse(store.clearIfSessionMatches("sid-1"))
        assertTrue("corrupt session file preserved", sessionFile.exists())

        val drain = WipeJournalExecutor.drainOnStartup(
            journal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = {
                wipeCalls.incrementAndGet()
                true
            },
            inspectStoredSession = inspect,
        ) as WipeDrainResult.Completed

        assertEquals("COMMITTED entry remains pending when session is unreadable", 1, drain.remainingCommitted.size)
        assertEquals("zero wipes when session file is unreadable", 0, wipeCalls.get())
        assertTrue("all local files preserved", files.all { it.exists() })
        assertEquals("all Keystore aliases preserved", 2, aliases.size)
        assertTrue("corrupt session file still preserved", sessionFile.exists())

        // Pre-sign-in check also refuses without deleting anything when session is unreadable.
        assertFalse(
            WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = journal,
                key = AccountNamespaceKey.of(origin, userId, ""),
                wipeStoresVerified = {
                    wipeCalls.incrementAndGet()
                    true
                },
                inspectStoredSession = inspect,
            ),
        )
        assertEquals(0, wipeCalls.get())
        assertTrue(files.all { it.exists() })
    }

    @Test
    fun ringControllerLockOrderStressTestHasZeroDeadlocksAndRefreshPreservesActiveRing() {
        val owner = AccountSessionOwner()
        val acct = sampleAccount(sessionId = "sid-ring-1")
        owner.publishSession(acct, AccessState.ACTIVE)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val ringStore = InMemoryRingStore()
        val ringPlatform = NoopRingPlatform()
        val controller = RingController(
            store = ringStore,
            sealer = object : WakeSealer {
                override fun seal(rawWakeId: String, wakeHash: String): ByteArray = rawWakeId.toByteArray()
                override fun open(sealed: ByteArray, wakeHash: String): String = String(sealed)
                override fun deleteKey() {}
            },
            platform = ringPlatform,
            resolveAuth = {
                val snap = owner.snapshot.value
                val live = snap.account ?: return@RingController RingAuthContext.Refused
                if (!snap.isActive) return@RingController RingAuthContext.Refused
                RingAuthContext.Authorized(
                    identity = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(live.origin), live.sessionToken),
                    epoch = snap.accessEpoch,
                    pin = live.pin,
                    isHostedKeyring = false,
                    port = object : RingWakePort {
                        override suspend fun claim(wakeId: String) = RingClaimResult.NotFound
                        override suspend fun decline(ringId: String) = RingDeclineResult.Done(ringId, "declined")
                    },
                    onUnauthorized = { _, _ -> },
                )
            },
            currentSessionAndEpoch = {
                val snap = owner.snapshot.value
                val live = snap.account ?: return@RingController null
                if (!snap.isActive) null
                else SessionIdentity(KeyringOriginPolicy.normalizeOrigin(live.origin), live.sessionToken) to snap.accessEpoch
            },
            scope = scope,
            workDispatcher = Dispatchers.IO,
        )

        // Profile refresh does NOT bump accessEpoch -> ring session identity+epoch stays identical.
        val beforeRefresh = owner.snapshot.value.accessEpoch
        owner.updateAccountInPlace("sid-ring-1") { it.copy(displayName = "Alice Refreshed") }
        assertEquals(beforeRefresh, owner.snapshot.value.accessEpoch)

        // Hammer RingController + AccountSessionOwner concurrently across threads to prove zero lock inversion.
        val pool = Executors.newFixedThreadPool(4)
        val done = CountDownLatch(4)
        val errors = CopyOnWriteArrayList<Throwable>()
        try {
            pool.submit {
                try {
                    repeat(500) {
                        controller.activeRingForHandle("h-$it")
                        controller.handleForRingId("r-$it")
                    }
                } catch (t: Throwable) {
                    errors += t
                } finally {
                    done.countDown()
                }
            }
            pool.submit {
                try {
                    repeat(500) {
                        owner.publishPaused("sid-ring-1", acct.copy(reauthRequired = true))
                        // Teardown runs strictly outside gateLock.
                        controller.onEpochBump(
                            SessionIdentity(KeyringOriginPolicy.normalizeOrigin(acct.origin), acct.sessionToken),
                            wipeAllStorage = false,
                        )
                        val ep = owner.snapshot.value.accessEpoch
                        owner.publishResumedIfCurrent("sid-ring-1", ep, acct)
                    }
                } catch (t: Throwable) {
                    errors += t
                } finally {
                    done.countDown()
                }
            }
            pool.submit {
                try {
                    repeat(500) {
                        owner.updateAccountInPlace("sid-ring-1") { it.copy(displayName = "Name $it") }
                        owner.setServerModeNotice("sid-ring-1", it % 2 == 0)
                    }
                } catch (t: Throwable) {
                    errors += t
                } finally {
                    done.countDown()
                }
            }
            pool.submit {
                try {
                    repeat(500) {
                        owner.withGate { snap -> snap.accessEpoch }
                        controller.hasActiveRings()
                    }
                } catch (t: Throwable) {
                    errors += t
                } finally {
                    done.countDown()
                }
            }
            assertTrue("stress test completed without deadlock", done.await(15, TimeUnit.SECONDS))
            assertTrue("zero unexpected errors: $errors", errors.isEmpty())
        } finally {
            pool.shutdownNow()
            scope.cancel()
        }
    }

    @Test
    fun startupRecoveryNeverClearsStorageErrorWhenKeystoreIsLockedAndRestoresOnceUnlocked() {
        val dir = Files.createTempDirectory("kymessages-keystore-lock-").toFile()
        try {
            val owner = AccountSessionOwner()
            val journal = WipeJournal(File(dir, WipeJournal.FILENAME))
            val sessionFile = File(dir, SessionStore.FILENAME)
            var keystoreLocked = false
            val store = SessionStore(
                file = sessionFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ ->
                    if (keystoreLocked) {
                        throw java.security.KeyStoreException("DEVICE_LOCKED")
                    }
                    s
                },
            )
            val saved = StoredAccount(
                origin = "https://chat.example.test",
                pin = null,
                authMode = AuthMode.SESSION,
                userId = "u-lock",
                username = "alice",
                displayName = "Alice",
                role = "user",
                orgId = "",
                sessionToken = "tok-lock-1",
                deviceName = "Phone",
                keyringClassified = true,
                sessionId = "sid-lock-1",
            )
            assertTrue(store.saveChecked(saved))

            // 1. Simulated restart while Keystore is locked -> SessionUnreadable -> STORAGE_ERROR.
            keystoreLocked = true
            val firstLoad = StartupSessionLoader.loadAfterJournalDrain(
                sessionOwner = owner,
                wipeJournal = journal,
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = { StoredSessionCheck.Unreadable },
                loadSessionResult = { store.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
            )
            assertTrue(firstLoad is StartupAccountLoadResult.SessionUnreadable)
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)

            // 2. Calling retryRecovery (retryUnverifiedWipes) while Keystore is STILL locked MUST
            // stay in STORAGE_ERROR — never call finishToNone or reveal sign-in!
            var restoredFromRetry: StoredAccount? = null
            val retryWhileLocked = StartupSessionLoader.retryRecovery(
                sessionOwner = owner,
                wipeJournal = journal,
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = { StoredSessionCheck.Unreadable },
                loadSessionResult = { store.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                onSignedOut = {},
                onRestored = { restoredFromRetry = it },
            )
            assertTrue(retryWhileLocked is StartupAccountLoadResult.SessionUnreadable)
            assertEquals(
                "locked Keystore retry must stay STORAGE_ERROR, never finishToNone",
                AccessState.STORAGE_ERROR,
                owner.snapshot.value.access,
            )
            assertNull(restoredFromRetry)
            assertTrue("session file stays intact on disk", sessionFile.exists())

            // 3. Build-rejected session (e.g., prod session in staging) also stays STORAGE_ERROR.
            keystoreLocked = false
            val rejectedResult = StartupSessionLoader.retryRecovery(
                sessionOwner = owner,
                wipeJournal = journal,
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = {
                    StoredSessionCheck.Present(saved.sessionId, AccountNamespaceKey.of(saved))
                },
                loadSessionResult = { store.loadResult() },
                restorableForBuild = { null },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                onSignedOut = {},
                onRestored = { restoredFromRetry = it },
            )
            assertTrue(rejectedResult is StartupAccountLoadResult.RejectedForBuild)
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertNull(restoredFromRetry)

            // 4. Keystore unlocked & build accepts session -> retryRecovery restores the exact saved session!
            val retryUnlocked = StartupSessionLoader.retryRecovery(
                sessionOwner = owner,
                wipeJournal = journal,
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = {
                    StoredSessionCheck.Present(saved.sessionId, AccountNamespaceKey.of(saved))
                },
                loadSessionResult = { store.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                onSignedOut = {},
                onRestored = {
                    restoredFromRetry = it
                    owner.publishSession(it, AccessState.ACTIVE)
                },
            )
            assertTrue(retryUnlocked is StartupAccountLoadResult.Restored)
            assertEquals("sid-lock-1", restoredFromRetry?.sessionId)
            assertEquals(AccessState.ACTIVE, owner.snapshot.value.access)

            // Every later unlock leaves the open session alone and rebuilds nothing, also when its file can't be read then.
            restoredFromRetry = null
            val opened = owner.snapshot.value
            for (onUnlock in listOf(store.loadResult(), SessionLoadResult.Unreadable(sessionFile, java.io.IOException("locked again")))) {
                StartupSessionLoader.retryRecovery(
                    sessionOwner = owner,
                    wipeJournal = journal,
                    clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                    wipeStoresVerified = { true },
                    inspectStoredSession = {
                        StoredSessionCheck.Present(saved.sessionId, AccountNamespaceKey.of(saved))
                    },
                    loadSessionResult = { onUnlock },
                    restorableForBuild = { it },
                    isPausePersistPending = { false },
                    isSigningOutPersistPending = { false },
                    onSignedOut = {},
                    onRestored = { restoredFromRetry = it },
                )
                assertNull(restoredFromRetry)
                assertEquals(opened, owner.snapshot.value)
            }

            // 5. Only a genuinely Empty reload clears STORAGE_ERROR to NONE.
            store.clear()
            owner.publishStorageError("transient error")
            val emptyRecovery = StartupSessionLoader.retryRecovery(
                sessionOwner = owner,
                wipeJournal = journal,
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = { StoredSessionCheck.Absent },
                loadSessionResult = { store.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                onSignedOut = {},
                onRestored = { restoredFromRetry = it },
            )
            assertEquals(StartupAccountLoadResult.Empty, emptyRecovery)
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun transitionTableForbidsLeavingSigningOutBackToActiveOrPaused() {
        val owner = AccountSessionOwner()
        val acct = StoredAccount(
            origin = "https://chat.example.test",
            pin = null,
            authMode = AuthMode.SESSION,
            userId = "u-1",
            username = "alice",
            displayName = "Alice",
            role = "user",
            orgId = "",
            sessionToken = "tok-1",
            deviceName = "Phone",
            keyringClassified = true,
            sessionId = "sid-so-1",
        )
        owner.publishSession(acct, AccessState.ACTIVE)
        val signingOutSnap = owner.publishSigningOut(
            "sid-so-1",
            acct.copy(sessionState = org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT, reauthRequired = true),
        )!!
        assertEquals(AccessState.SIGNING_OUT, signingOutSnap.access)

        assertNull("cannot pause from SIGNING_OUT", owner.publishPaused("sid-so-1", acct))
        assertNull("cannot resume from SIGNING_OUT", owner.publishResumedIfCurrent("sid-so-1", signingOutSnap.accessEpoch, acct))
        assertNull("cannot update in place from SIGNING_OUT", owner.updateAccountInPlace("sid-so-1") { it.copy(displayName = "X") })
        owner.publishSession(acct, AccessState.ACTIVE)
        assertEquals(AccessState.SIGNING_OUT, owner.snapshot.value.access)
        assertNotNull(owner.finishToNone("sid-so-1"))
        assertEquals(AccessState.NONE, owner.snapshot.value.access)
    }

    private class InMemoryRingStore : RingStore {
        private val seq = AtomicInteger(100)
        override fun tryTakeWake(
            wakeHash: String,
            wakeSealed: ByteArray?,
            owner: String,
            taskGen: Long,
            leaseUntilMs: Long,
            windowEndMs: Long,
            activeTaskGens: Set<Long>,
            nowMs: Long,
        ): TakeWakeResult = TakeWakeResult.AlreadyHandledOrBusy
        override fun countWakesWithWindowEnd(afterMs: Long, untilMs: Long): Int = 0
        override fun renewWakeLease(wakeHash: String, owner: String, taskGen: Long, newLeaseUntilMs: Long): Boolean = false
        override fun markWakeRetry(wakeHash: String, owner: String, taskGen: Long, retryAfterMs: Long, attempts: Int): Boolean = false
        override fun markWakeTerminal(wakeHash: String, owner: String, taskGen: Long, state: WakeState, nowMs: Long): Boolean = true
        override fun forceWakeIgnored(wakeHash: String, nowMs: Long) {}
        override fun findEligibleWakes(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<WakeRow> = emptyList()
        override fun tryReserveSlot(
            ringId: String,
            owner: String,
            taskGen: Long,
            leaseUntilMs: Long,
            ringExpiresAtMs: Long,
            activeTaskGens: Set<Long>,
            nowMs: Long,
        ): ReserveSlotResult {
            val id = seq.incrementAndGet()
            return ReserveSlotResult.Acquired(
                RingSlotRow(ringId, RingSlotState.RESERVED, owner, taskGen, leaseUntilMs, ringExpiresAtMs, null, id, id * 10, false),
                tookOverStale = false,
            )
        }
        override fun markSlotRinging(ringId: String, owner: String, taskGen: Long): Boolean = true
        override fun releaseReservedSlot(ringId: String, owner: String, taskGen: Long): Boolean = true
        override fun rotateSlotRequestCodes(ringId: String): RingSlotRow? = null
        override fun markSlotEnded(ringId: String, locallyDeclined: Boolean, nowMs: Long): RingSlotRow? = null
        override fun getSlot(ringId: String): RingSlotRow? = null
        override fun insertPendingDeclineAndEndSlot(row: PendingDeclineRow, nowMs: Long): Boolean = true
        override fun findEligibleDeclines(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<PendingDeclineRow> = emptyList()
        override fun tryLeasePendingDecline(
            ringId: String,
            owner: String,
            taskGen: Long,
            epoch: Long,
            leaseUntilMs: Long,
            activeTaskGens: Set<Long>,
            nowMs: Long,
        ): PendingDeclineRow? = null
        override fun updatePendingDeclineRetry(ringId: String, owner: String, taskGen: Long, retryAfterMs: Long, attempts: Int): Boolean = true
        override fun deletePendingDecline(ringId: String): Boolean = true
        override fun deletePendingDeclinesForSession(sessionOrigin: String, sessionTokenHash: String): Int = 0
        override fun deleteAllPendingDeclines(): Int = 0
        override fun hasPendingDeclines(): Boolean = false
        override fun earliestPendingDeadlineMs(owner: String, activeTaskGens: Set<Long>, nowMs: Long): Long? = null
        override fun purge(owner: String, activeTaskGens: Set<Long>, nowMs: Long): PurgeReport = PurgeReport(emptyList())
        override fun wipeAll() {}
    }

    private class NoopRingPlatform : RingPlatformPort {
        override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean = true
        override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) {}
        override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) {}
        override fun postMissedCall(ringId: String, callerName: String?, roomId: String?) {}
        override fun cancelMissedCalls() {}
        override fun schedulePendingDeclineJob() {}
        override fun cancelPendingDeclineJob() {}
    }

    /** Deletes what a wipe of [entry] deletes, as the app does. */
    private fun wipeSeeded(
        entry: WipeJournalEntry,
        stores: Map<String, List<File>>,
        aliases: MutableSet<String>,
    ): Boolean {
        entry.wipedNamespaceKeys.forEach { key ->
            stores.getValue(key.storageNamespace).forEach { it.delete() }
            aliases -= AndroidCryptoStorage.keyAlias(key.origin, key.userId, key.storageNamespace)
            aliases -= AndroidChatStorage.keyAlias(key.origin, key.userId, key.storageNamespace)
        }
        return true
    }

    private fun inspect(store: SessionStore): StoredSessionCheck = when (val peeked = store.peekResult()) {
        SessionLoadResult.Empty -> StoredSessionCheck.Absent
        is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
        is SessionLoadResult.Loaded ->
            StoredSessionCheck.Present(peeked.account.sessionId, AccountNamespaceKey.of(peeked.account))
    }

    @Test
    fun anUnfinishedHostedWipeKeepsTheOrdinaryStoresOfANewerSession() {
        val origin = "https://chat.example.test"
        val userId = "u-overlap"
        val store = SessionStore(File(tempDir, SessionStore.FILENAME), { p, _ -> p }, { s, _ -> s })
        assertTrue(store.saveChecked(sampleAccount(origin = origin, userId = userId, sessionId = "sid-new")))
        for (isFallback in listOf(false, true)) {
            val journal = WipeJournal(File(tempDir, "journal-$isFallback"))
            val aliases = mutableSetOf<String>()
            val stores = listOf("", "hosted").associateWith { seedStores(origin, userId, it, aliases) }
            val entry = WipeJournalEntry("sid-old", origin, userId, "hosted", true, WipeStage.COMMITTED, "hosted_wipe", 100L)
            if (!isFallback) {
                assertTrue(journal.recordIntended(entry))
                assertTrue(journal.promoteToCommitted("sid-old"))
            }

            val drain = WipeJournalExecutor.drainOnStartup(
                journal = journal,
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                wipeStoresVerified = { wipeSeeded(it, stores, aliases) },
                inspectStoredSession = { inspect(store) },
                loadFallbackPendingWipes = { if (isFallback) listOf(entry) else emptyList() },
            ) as WipeDrainResult.Completed

            assertTrue(drain.remainingCommitted.isEmpty())
            assertTrue(journal.committedEntries().isEmpty())
            assertTrue("ordinary stores kept", stores.getValue("").all { it.exists() })
            assertTrue("hosted stores deleted", stores.getValue("hosted").none { it.exists() })
            assertEquals(
                setOf(
                    AndroidCryptoStorage.keyAlias(origin, userId, ""),
                    AndroidChatStorage.keyAlias(origin, userId, ""),
                ),
                aliases,
            )
            assertEquals("sid-new", (store.peekResult() as SessionLoadResult.Loaded).account.sessionId)
        }
    }

    @Test
    fun aHostedWipeIsFinishedBeforeAnOrdinarySessionOfTheSameUserIsSaved() {
        val origin = "https://chat.example.test"
        val userId = "u-overlap"
        val ordinary = AccountNamespaceKey.of(origin, userId, "")
        val entry = WipeJournalEntry("sid-old", origin, userId, "hosted", true, WipeStage.COMMITTED, "hosted_wipe", 100L)
        for (isFallback in listOf(false, true)) {
            val journal = WipeJournal(File(tempDir, "journal-before-$isFallback"))
            if (!isFallback) {
                assertTrue(journal.recordIntended(entry))
                assertTrue(journal.promoteToCommitted("sid-old"))
            }
            val wiped = mutableListOf<List<String>>()
            var works = false
            fun ensure(key: AccountNamespaceKey) = WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = journal,
                key = key,
                wipeStoresVerified = { e ->
                    wiped += e.wipedNamespaceKeys.map { it.storageNamespace }
                    works
                },
                loadFallbackPendingWipes = { if (isFallback) listOf(entry) else emptyList() },
            )

            assertTrue("another user is not held up", ensure(AccountNamespaceKey.of(origin, "u-other", "")))
            assertTrue(wiped.isEmpty())
            assertFalse("no sign-in while the wipe is unfinished", ensure(ordinary))
            works = true
            assertTrue(ensure(ordinary))
            assertEquals(listOf(listOf("hosted", ""), listOf("hosted", "")), wiped)
            assertTrue(journal.committedEntries().isEmpty())
        }
    }

    @Test
    fun aSuspensionLastsOnlyWhileItIsTheLatestAnswerAndHidesNoRevocation() {
        fun after(previous: String?, answered: String?, pending: Boolean = false) =
            AuthResponseClassifier.pauseReasonAfter(previous, answered, pending)
        assertEquals("org_not_active", after(null, "org_not_active"))
        assertEquals("org_not_active", after("session_expired", "org_not_active"))
        assertEquals("session_expired", after("org_not_active", "session_expired"))
        assertNull("a plain refusal asks for a sign-in again", after("org_not_active", null))
        assertEquals("session_expired", after("session_expired", null))
        assertEquals("session_revoked", after("session_revoked", "org_not_active", pending = true))
    }

    @Test
    fun aWipeFinishedFromTheJournalFindsTheStoresOfAnOriginWithADefaultPort() {
        val saved = "https://chat.example.test:443"
        val canonical = "https://chat.example.test"
        // How the stores are named and how the entry names them; an older version wrote it canonical.
        val cases = listOf(saved to saved, saved to canonical, canonical to saved, canonical to canonical)
        for ((stored, recorded) in cases) for (namespace in listOf("", "hosted")) {
            val name = "$stored, recorded as $recorded, '$namespace'"
            val aliases = mutableSetOf<String>()
            // The hosted wipe also takes the stores from before the server switched, saved in the other form.
            val files = seedStores(stored, "u-1", namespace, aliases) + seedStores(saved, "u-1", "", aliases)
            val other = seedStores(saved, "u-2", namespace, aliases)
            val file = File(tempDir, "journal-port-${name.hashCode()}")
            val entry = WipeJournalEntry("sid-1", recorded, "u-1", namespace, namespace.isNotEmpty(), WipeStage.INTENDED, "test", 100L, confirmed = true)
            assertTrue(WipeJournal(file).recordIntended(entry))

            val journal = WipeJournal(file)
            assertEquals(name, recorded, journal.committedEntries().single().origin)
            assertTrue(name, journal.hasCommittedEntryFor(AccountNamespaceKey.of(canonical, "u-1", namespace)))
            var goneBeforeTheEntry = false
            val drained = WipeJournalExecutor.drainOnStartup(
                journal = journal,
                clearSessionIfMatches = { true },
                wipeStoresVerified = { e ->
                    val ok = WipeJournalExecutor.namespacesToWipeFor(e.storageNamespace, e.hostedKeyring).all { ns ->
                        WipeJournalExecutor.originsToWipeFor(e.origin).all { o ->
                            AndroidCryptoStorage.wipeVerifiedAt(tempDir, o, e.userId, ns, { aliases.remove(it) }, { it in aliases }) &&
                                AndroidChatStorage.wipeVerifiedAt(tempDir, o, e.userId, ns, { aliases.remove(it) }, { it in aliases })
                        }
                    }
                    goneBeforeTheEntry = files.none { it.exists() } && journal.committedEntries().size == 1
                    ok
                },
            )
            assertTrue(name, drained is WipeDrainResult.Completed && drained.remainingCommitted.isEmpty())
            assertTrue(name, goneBeforeTheEntry)
            assertEquals("$name: only the other account's keys are left", 2, aliases.size)
            assertTrue("$name: the other account is kept", other.all { it.exists() })
            assertTrue(name, journal.committedEntries().isEmpty())
        }
    }

    @Test
    fun theFormsOfAnOriginThatNameStores() {
        val https = "https://chat.example.test"
        assertEquals(setOf(https, "$https:443"), WipeJournalExecutor.originsToWipeFor(https))
        assertEquals(setOf(https, "$https:443"), WipeJournalExecutor.originsToWipeFor("$https:443"))
        assertEquals(setOf("$https:8443"), WipeJournalExecutor.originsToWipeFor("$https:8443"))
        assertEquals(setOf("http://127.0.0.1", "http://127.0.0.1:80"), WipeJournalExecutor.originsToWipeFor("http://127.0.0.1"))
        assertEquals(setOf("not an origin"), WipeJournalExecutor.originsToWipeFor("not an origin"))
    }
}

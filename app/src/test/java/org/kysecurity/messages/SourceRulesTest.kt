package org.kysecurity.messages

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SourceRulesTest {
    private val sources = File("src/main/java").walkTopDown().filter { it.extension == "kt" }.toList()
    private val manifest = File("src/main/AndroidManifest.xml").readText()

    @Test
    fun productNamesComeFromBrandConfigs() {
        val strings = Regex("""<string name="(\w+)"[^>]*>([^<]*)<""")
            .findAll(File("src/main/res/values/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
        val hardcodedBrand = strings.filterValues {
            Regex("""\b(KyMessages|Krotri|KyIdentity|Zentri)\b""").containsMatchIn(it) ||
                Regex("""trade name""", RegexOption.IGNORE_CASE).containsMatchIn(it)
        }
        assertEquals(emptyMap<String, String>(), hardcodedBrand)
        val generated = setOf("brand_name", "app_name", "operator_line", "account_brand_name")
        assertTrue("Generated brand strings must not be in strings.xml", strings.keys.none { it in generated })

        val kyJson = JSONObject(File("brand-build.json").readText())
        val kyMsg = kyJson.getJSONObject("products").getJSONObject("kymessage").getJSONObject("native")
        assertEquals("KyMessages", kyMsg.getString("name"))
        assertEquals("KyMessages", kyMsg.getString("launcherLabel"))
        assertEquals("Built on Ky\u00a0Technologies.", kyJson.getJSONObject("strings").getString("operatorLine"))

        val krotriJson = JSONObject(File("brand-build-krotri.json").readText())
        val krotriMsg = krotriJson.getJSONObject("products").getJSONObject("kymessage").getJSONObject("native")
        assertEquals("Krotri Chat", krotriMsg.getString("name"))
        assertEquals("Chat", krotriMsg.getString("launcherLabel"))
        assertEquals(
            "Krotri, built on Ky\u00a0Technologies.",
            krotriJson.getJSONObject("strings").getString("operatorLine"),
        )
        assertEquals("heather-pair", krotriJson.getString("defaultTheme"))
        assertFalse(File("brand-build-krotri.json").readText().contains("trade name", ignoreCase = true))
    }

    @Test
    fun activeFlavorBrandConfigMatchesProfile() {
        assertTrue(
            "unexpected flavor ${BuildConfig.FLAVOR}",
            BuildConfig.FLAVOR in setOf("krotriPlay", "krotriGithub", "krotriFdroid", "kyFdroid"),
        )
        assertEquals("org.kysecurity.messages", BuildConfig.APPLICATION_ID)
        val isKrotri = BuildConfig.FLAVOR_brand == "krotri"
        val isPlay = BuildConfig.FLAVOR_channel == "play"
        assertEquals(isPlay, BuildConfig.IS_PLAY_CHANNEL)
        if (isKrotri) {
            assertEquals("krotri", BuildConfig.BRAND_PROFILE)
            assertEquals("Krotri Chat", BuildConfig.BRAND_NAME)
            assertEquals("Krotri Account", BuildConfig.ACCOUNT_BRAND_NAME)
            assertEquals("heather-pair", BuildConfig.DEFAULT_THEME_PAIR)
            assertEquals(
                "Krotri, built on Ky\u00a0Technologies.",
                BuildConfig.OPERATOR_LINE,
            )
        } else {
            assertEquals("ky", BuildConfig.BRAND_PROFILE)
            assertEquals("KyMessages", BuildConfig.BRAND_NAME)
            assertEquals("KyIdentity", BuildConfig.ACCOUNT_BRAND_NAME)
            assertEquals("busnes-pair", BuildConfig.DEFAULT_THEME_PAIR)
            assertEquals("Built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
        }
    }

    @Test
    fun everyWipeOfAnAccountsStoresCoversEveryFormOfItsOrigin() {
        val app = File("src/main/java/org/kysecurity/messages/KyMessagesApp.kt").readText()
        val calls = Regex("""Android(Crypto|Chat)Storage\.wipeVerified\((.*)\)""")
        assertEquals(List(2) { "this, named, userId, ns" }, calls.findAll(app).map { it.groupValues[2] }.toList())
        assertTrue(app.contains("for ((named, ns) in WipeJournalExecutor.storesToWipeFor(origin, storageNamespace, hostedKeyring, keepOrdinaryStores)) {"))
        val others = sources.filter { it.name != "KyMessagesApp.kt" && calls.containsMatchIn(it.readText()) }.map { it.name }
        assertEquals(emptyList<String>(), others)
    }

    @Test
    fun keyringLifecycleIsAppNeutralAndTheOnlyVaultCaller() {
        // The core that Notes, Mail and Drive copy: no Chat, Android or app-storage types.
        val allowed = listOf("kotlin.", "kotlinx.coroutines.", "java.", "org.kysecurity.messages.core.keyring.")
        val lifecycle = sources.filter { it.path.contains("core/keyring/lifecycle/") }
        assertTrue(lifecycle.size >= 4)
        val bad = lifecycle.flatMap { f ->
            Regex("""^import ([\w.]+)""", RegexOption.MULTILINE).findAll(f.readText())
                .map { it.groupValues[1] }
                .filter { imp -> allowed.none { imp.startsWith(it) } }
                .map { "${f.name}: $it" }
                .toList()
        }
        assertEquals(emptyList<String>(), bad)

        // Only the lifecycle touches the vault: the app builds it as a local and hands it over.
        val builders = sources.filter { it.readText().contains("KeyringSubkeyStore(") }.map { it.name }.sorted()
        assertEquals(listOf("KeyringSubkeyStore.kt", "KyMessagesApp.kt"), builders)
        assertTrue(File("src/main/java/org/kysecurity/messages/KyMessagesApp.kt").readText().contains("val vault = KeyringSubkeyStore("))
        // Tier 1 store wipes happen only in the lifecycle's app port.
        val wipers = sources.filter { Regex("""Android(Crypto|Chat)Storage\.wipe(Verified)?\(""").containsMatchIn(it.readText()) }.map { it.name }
        assertEquals(listOf("KyMessagesApp.kt"), wipers)
    }

    /** Others may have joined since the camera was asked for. WebRTC does not run in these tests. */
    @Test
    fun theRoomForVideoIsAskedRightBeforeACameraGoesOnALink() {
        val source = sources.single { it.name == "AndroidCallMediaBackend.kt" }.readLines()
        val adds = source.indices.filter { ".addTrack(" in source[it] && "p2pAudioTrack" !in source[it] && "remote" !in source[it] }
        assertEquals("a new way onto a link needs the question too", 2, adds.size)
        for (line in adds) {
            assertTrue("line ${line + 1}", source.subList(maxOf(0, line - 3), line + 1).any { "mayAddVideo()" in it })
        }
        val publish = source.indexOfFirst { "p2pVideoEnabled = true" in it }
        assertTrue("camera switched on", source.subList(maxOf(0, publish - 12), publish).any { "!mayAddVideo()" in it })
    }

    /** Only a dialog that knows the cover waits for it (ReturnCover). */
    @Test
    fun everyDialogWaitsForTheCover() {
        val window = Regex("""\b(AlertDialog|Dialog|Popup|DropdownMenu|ModalBottomSheet)\(""")
        assertEquals(listOf("ReturnCover.kt"), sources.filter { window.containsMatchIn(it.readText()) }.map { it.name })
    }

    @Test
    fun coreHasNoAndroidImports() {
        val core = sources.filter { it.path.contains("/core/") }
        assertTrue(core.isNotEmpty())
        val offenders = core.filter {
            Regex("""^import (android|androidx|com\.google)\.""", RegexOption.MULTILINE)
                .containsMatchIn(it.readText())
        }
        assertEquals(emptyList<File>(), offenders)
    }

    @Test
    fun onlyDeviceTlsConstructsAuthApiAndOnlyAuthApiOpensConnections() {
        val makers = sources.filter { Regex("""\bAuthApi\(""").containsMatchIn(it.readText()) }.map { it.name }.sorted()
        assertEquals(listOf("AuthApi.kt", "DeviceTls.kt"), makers)
        val openers = sources.filter { it.readText().contains("openConnection(") }.map { it.name }
        assertEquals(listOf("AuthApi.kt"), openers)
    }

    @Test
    fun noTestCertificateCanShip() {
        val keys = File("src/main").walkTopDown()
            .filter { it.extension in setOf("pem", "key", "crt", "p12", "jks") }
            .toList()
        assertEquals(emptyList<File>(), keys)
    }

    @Test
    fun manifestKeepsDataOnTheDevice() {
        for (attr in listOf(
            """android:allowBackup="false"""",
            """android:fullBackupContent="false"""",
            """android:dataExtractionRules="@xml/data_extraction_rules"""",
            """android:networkSecurityConfig="@xml/network_security_config"""",
            """android:usesCleartextTraffic="false"""",
        )) {
            assertTrue("manifest lacks $attr", manifest.contains(attr))
        }
    }

    @Test
    fun onlySystemCasAreTrusted() {
        val config = File("src/main/res/xml/network_security_config.xml").readText()
            .replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")
        assertTrue(config.contains("""cleartextTrafficPermitted="false""""))
        assertEquals(
            listOf("system"),
            Regex("""<certificates src="(\w+)"""").findAll(config).map { it.groupValues[1] }.toList(),
        )
        assertTrue("no per-domain overrides", !config.contains("<domain-config"))
    }

    @Test
    fun backupAndTransferExcludeEveryDomain() {
        val rules = File("src/main/res/xml/data_extraction_rules.xml").readText()
        val domains = listOf(
            "root", "database", "sharedpref", "file", "external",
            "device_root", "device_database", "device_sharedpref", "device_file",
        )
        for (section in listOf("cloud-backup", "device-transfer")) {
            val body = Regex("<$section>(.*?)</$section>", RegexOption.DOT_MATCHES_ALL).find(rules)!!.groupValues[1]
            for (d in domains) assertTrue("$section misses $d", body.contains("""<exclude domain="$d" path="." />"""))
            assertTrue("$section must not include anything", !body.contains("<include"))
        }
    }

    @Test
    fun minSdkIsPinnedAt31OrHigherAndKeyringAppLinkManifestGuardsHold() {
        val gradle = File("build.gradle.kts").readText()
        val minSdkMatch = Regex("""minSdk\s*=\s*(\d+)""").find(gradle)
        assertTrue("minSdk must be declared in app/build.gradle.kts", minSdkMatch != null)
        assertTrue("minSdk must be >= 31 for DomainVerificationManager", minSdkMatch!!.groupValues[1].toInt() >= 31)

        // KeyringCallbackActivity must be exported HTTPS App Link ONLY (never a custom scheme).
        val cbBlock = Regex(
            """<activity[^>]*android:name="\.KeyringCallbackActivity"[^>]*>.*?</activity>""",
            RegexOption.DOT_MATCHES_ALL,
        ).find(manifest)?.value
        assertTrue("KeyringCallbackActivity must be declared in AndroidManifest.xml", cbBlock != null)
        for (required in listOf(
            """android:exported="true"""",
            """android:launchMode="singleTask"""",
            """android:excludeFromRecents="true"""",
            """android:noHistory="true"""",
            """android:autoVerify="true"""",
            """android:scheme="https"""",
            """android:host="${'$'}{keyringCallbackHost}"""",
            """android:path="/auth/android/callback"""",
        )) {
            assertTrue("KeyringCallbackActivity lacks $required", cbBlock!!.contains(required))
        }
        assertFalse(
            "KeyringCallbackActivity must never accept a custom URL scheme",
            Regex("""android:scheme="(?!https")""").containsMatchIn(cbBlock!!),
        )
        assertFalse(
            "src/staging/AndroidManifest.xml must not exist (use keyringCallbackHost placeholder so staging never inherits prod host)",
            File("src/staging/AndroidManifest.xml").exists(),
        )
        assertTrue(
            "defaultConfig must bind keyringCallbackHost to chat.krotri.app",
            gradle.contains("""manifestPlaceholders["keyringCallbackHost"] = "chat.krotri.app""""),
        )
        assertTrue(
            "staging buildType must bind keyringCallbackHost to chat.staging.krotri.app",
            gradle.contains("""manifestPlaceholders["keyringCallbackHost"] = "chat.staging.krotri.app""""),
        )
    }

    /**
     * Call key rotation v2 §5.1 test 3: nothing reaches into LiveKit's private state, and no
     * sender's key index is ever moved. Same-slot rotation needs neither.
     */
    @Test
    fun callMediaNeverReflectsIntoLiveKitOrMovesASendersKeyIndex() {
        val reflective = Regex("""getDeclaredField|getDeclaredMethod|setAccessible|isAccessible\s*=|java\.lang\.reflect|kotlin\.reflect\.full""")
        for (file in sources) {
            val text = file.readText()
            if (!Regex("""import (io\.livekit|livekit\.org)""").containsMatchIn(text)) continue
            assertFalse("${file.path} reflects into LiveKit", reflective.containsMatchIn(text))
        }
        for (file in sources) {
            for (call in Regex("""\.setKeyIndex\(([^)]*)\)""").findAll(file.readText())) {
                assertEquals(
                    "${file.path}: a sender's key index is only ever the fixed send slot",
                    "RawCallKeyProvider.SEND_SLOT",
                    call.groupValues[1].trim(),
                )
            }
        }
    }

    /** §5.1 tests 3 and 4: our send key only ever goes to slot 1, and no frame leaves before a key. */
    @Test
    fun rawCallKeyProviderPinsTheSendSlotAndDropsFramesBeforeAKey() {
        val provider = File("src/main/java/org/kysecurity/messages/calls/RawCallKeyProvider.kt").readText()
        val setSendKey = provider.substringAfter("override fun setSendKey(").substringBefore("override fun suspendSend(")
        assertTrue("setSendKey must take its slot from CallFrameFormat.sendSlot", setSendKey.contains("CallFrameFormat.sendSlot(index)"))
        assertFalse("setSendKey must not compute a slot of its own", setSendKey.contains("floorMod"))
        assertTrue(
            "discardFrameWhenCryptorNotReady must stay true",
            Regex("""\btrue,\s*// discardFrameWhenCryptorNotReady""").containsMatchIn(provider),
        )
        assertTrue(
            "our own identity always reports the send slot to LiveKit",
            provider.contains("if (participantId == selfPeerId) SEND_SLOT"),
        )
    }

    /** §5.7: a remote track that stops or goes, or whose transport closes, stops counting towards a stall. */
    /** `RingScreen` and `RingProtocol` hold the behaviour (`RingScreenTest`); this pins what feeds them. */
    @Test
    fun ringActivityAndPushServiceFeedTheRingGuards() {
        val activity = File("src/main/java/org/kysecurity/messages/ring/RingActivity.kt").readText()
        fun body(name: String) = activity.substringAfter("fun $name(").substringBefore("\n    }\n")
        assertTrue(body("onCreate").contains("screen.awaitRingEnd(app.ringController.endedRingEvents)"))
        assertTrue(body("onNewIntent").contains("showRing(intent)"))
        for (callback in listOf("onReceive", "onStart", "onResume", "onWindowFocusChanged")) {
            assertTrue(callback, body(callback).contains("screen.refreshKeyguard()"))
        }
        assertTrue(body("onStop").contains("screen.hideCaller()"))

        val push = File("src/main/java/org/kysecurity/messages/ring/KyMessagesUnifiedPushService.kt").readText()
        assertTrue(push.contains("RingProtocol.parseWakePayload(message.content)"))
        assertFalse("content must not be decoded outside the size check", push.contains("String(message.content"))

        // The Firebase library shows a notification in a push by itself, unless its fields are gone before it looks.
        val fcm = File("src/play/java/org/kysecurity/messages/ring/KyFirebaseMessagingService.kt").readText()
        val received = fcm.substringAfter("override fun handleIntent(").substringBefore("\n    }\n")
        assertTrue(received.substringBefore("super.handleIntent(intent)").contains("filter(RingProtocol::isPushNotificationField).forEach(intent::removeExtra)"))
        assertTrue(fcm.contains("RingProtocol.parseWakeMap("))
        assertTrue(
            Regex("""firebase_messaging_notification_delegation_enabled"\s+android:value="false""")
                .containsMatchIn(File("src/play/AndroidManifest.xml").readText()),
        )
    }

    @Test
    fun everyRemoteTrackEndReachesTheStallWatch() {
        val backend = File("src/main/java/org/kysecurity/messages/calls/AndroidCallMediaBackend.kt").readText()
        fun branch(event: String) = backend.substringAfter("is RoomEvent.$event ->").substringBefore("is RoomEvent.")
        assertTrue(branch("TrackUnsubscribed").contains("receiveTracks.gone("))
        assertTrue(branch("TrackUnpublished").contains("receiveTracks.gone("))
        assertTrue(branch("TrackMuted").contains("receiveTracks.paused("))
        assertTrue(branch("TrackUnmuted").contains("receiveTracks.resumed("))
        assertTrue(branch("ParticipantDisconnected").contains("receiveTracks.peerGone("))
        assertTrue(backend.substringAfter("private fun disconnectSfuLocked()").substringBefore("\n    private fun ").contains("receiveTracks.allGone"))
        assertTrue(backend.substringAfter("override fun onRemoveTrack(").substringBefore("}").contains("receiveTracks.gone("))
        assertTrue(backend.substringAfter("private fun disposeP2PLinkLocked(").substringBefore("\n    private fun ").contains("receiveTracks.peerGone("))
        // Every receive state goes through ReceiveTrackStates, so none can skip its bookkeeping.
        assertEquals(1, Regex("""receiveKeyListener\?\.invoke""").findAll(backend).count())
    }

    /**
     * Protective persistence, seal, wipe, and logout operations must never have their return
     * values silently ignored across production code (covers `/core/` where Android Lint's
     * `@CheckResult` cannot be imported, as well as the Android layer).
     */
    @Test
    fun protectiveResultsAreNeverIgnored() {
        val protectiveMethods = setOf(
            "sealBeforeChange",
            "saveChecked",
            "saveSessionChecked",
            "persistSessionChecked",
            "clearIfSessionMatches",
            "clearSessionIfMatches",
            "clearSessionChecked",
            "destroySessionKey",
            "markPausePersistPending",
            "clearPausePersistPending",
            "markSigningOutPersistPending",
            "clearSigningOutPersistPending",
            "markDeniedPersistPending",
            "clearDeniedPersistPending",
            "markWipePersistPending",
            "clearWipePersistPending",
            "markVaultWipePending",
            "clearVaultWipePending",
            "recordIntended",
            "promoteToCommitted",
            "removeEntry",
            "recordWipeCommitted",
            "wipeLocalStoresVerified",
            "wipeOrdinaryLocalStoresVerified",
            "wipeAccountStoresVerified",
            "wipeVerified",
            "wipeVerifiedAt",
            "removeWipeJournalEntry",
            "executeJournaledWipe",
            "ensureNamespaceCleanBeforeSignIn",
            "saveAllChecked",
            "clearChecked",
            "setAsideUnreadable",
            "setAsideCorrupt",
            "enqueueServerLogout",
            "enqueueServerLogoutResult",
            "logoutAttempt",
        )
        val methodAlt = protectiveMethods.joinToString("|")
        val bareStatementPattern = Regex("""^\s*(?:[\w.?!]+\.)?(?:$methodAlt)\s*\(""")
        val bareVaultWipePattern = Regex("""^\s*(?:vault|layout)\.wipe\s*\(""")
        val bareLogoutPattern = Regex("""^\s*(?:server|authApi|api\(\))\.logout\s*\(""")
        val bareRunCatchingPattern = Regex("""^\s*runCatching\s*\{[^}]*\b(?:$methodAlt|logout|(?:vault|layout)\.wipe)\s*\([^}]*\}\s*$""")
        val forEachDiscardingPattern = Regex("""\.forEach\s*\{[^}]*\b(?:$methodAlt|logout|(?:vault|layout)\.wipe)\s*\(""")
        val assignedProtectivePattern = Regex("""^\s*va[lr]\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*.*\b(?:$methodAlt|logout|(?:vault|layout)\.wipe)\s*\(""")

        val violations = mutableListOf<String>()
        for (file in sources) {
            // Strip block comments while keeping line count intact.
            val noBlockComments = file.readText().replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL)) { m ->
                m.value.map { if (it == '\n') '\n' else ' ' }.joinToString("")
            }
            val cleanedLines = noBlockComments.lines().map { it.substringBefore("//") }
            cleanedLines.forEachIndexed { idx, line ->
                val trimmed = line.trim()
                if (trimmed.isEmpty()) return@forEachIndexed
                if (trimmed.startsWith("fun ") || trimmed.startsWith("override fun ") ||
                    trimmed.startsWith("private fun ") || trimmed.startsWith("internal fun ") ||
                    trimmed.startsWith("suspend fun ") || trimmed.startsWith("override suspend fun ")
                ) {
                    return@forEachIndexed
                }
                val lineNo = idx + 1
                if (bareRunCatchingPattern.containsMatchIn(line)) {
                    violations += "${file.name}:$lineNo runCatching discards result: $trimmed"
                    return@forEachIndexed
                }
                if (forEachDiscardingPattern.containsMatchIn(line)) {
                    violations += "${file.name}:$lineNo forEach discards result: $trimmed"
                    return@forEachIndexed
                }
                // Assigning a protective result to `_name` or a variable that is never read counts as ignored.
                val assignedMatch = assignedProtectivePattern.find(line)
                if (assignedMatch != null && !trimmed.contains("acceptUnclearedMarker(")) {
                    val varName = assignedMatch.groupValues[1]
                    if (varName.startsWith("_")) {
                        violations += "${file.name}:$lineNo protective result assigned to ignored variable '$varName': $trimmed"
                        return@forEachIndexed
                    }
                    // Scan forward within the enclosing block (bounded by brace depth returning below 0)
                    // to verify `varName` is actually read after its declaration.
                    var braceDepth = 0
                    val varWord = Regex("""\b${Regex.escape(varName)}\b""")
                    var readAfter = false
                    for (j in (idx + 1) until cleanedLines.size) {
                        val candidate = cleanedLines[j]
                        if (varWord.containsMatchIn(candidate)) {
                            readAfter = true
                            break
                        }
                        for (ch in candidate) {
                            if (ch == '{') braceDepth++ else if (ch == '}') braceDepth--
                        }
                        if (braceDepth < 0) break
                    }
                    if (!readAfter) {
                        violations += "${file.name}:$lineNo protective result assigned to unread variable '$varName': $trimmed"
                        return@forEachIndexed
                    }
                }
                if (bareStatementPattern.containsMatchIn(line) ||
                    bareVaultWipePattern.containsMatchIn(line) ||
                    bareLogoutPattern.containsMatchIn(line)
                ) {
                    // Check if this line is the value of a multi-line expression (=, ->, &&, ||,
                    // if/else/try expression, or final return expression of a value-returning lambda).
                    val prevNonBlank = (idx - 1 downTo 0).firstOrNull { cleanedLines[it].trim().isNotEmpty() }
                        ?.let { cleanedLines[it].trim() }.orEmpty()
                    val isContinuation = prevNonBlank.endsWith("=") ||
                        prevNonBlank.endsWith("->") ||
                        prevNonBlank.endsWith("&&") ||
                        prevNonBlank.endsWith("||") ||
                        prevNonBlank.endsWith("?:") ||
                        prevNonBlank.endsWith("(") ||
                        prevNonBlank.endsWith("try {") ||
                        prevNonBlank.endsWith("else {") ||
                        Regex("""\bif\s*\(.*\)\s*\{$""").containsMatchIn(prevNonBlank) ||
                        Regex("""=\s*\{$""").containsMatchIn(prevNonBlank) ||
                        Regex("""=\s*\{[^}]*->$""").containsMatchIn(prevNonBlank) ||
                        Regex("""(?:=|return)\s+runCatching\s*\{$""").containsMatchIn(prevNonBlank)
                    // Also allow the final expression of a lambda block (next non-blank line starts with `}`),
                    // PROVIDED the expression itself is followed by `}` (returning its value from the lambda)
                    // and the enclosing block is NOT a `forEach` / `runCatching` / `fun ...() {` Unit block.
                    val callEndIdx = run {
                        var depth = 0
                        var end = idx
                        for (j in idx until cleanedLines.size) {
                            for (ch in cleanedLines[j]) {
                                if (ch == '(') depth++ else if (ch == ')') depth--
                            }
                            end = j
                            if (depth <= 0) break
                        }
                        end
                    }
                    val nextNonBlank = (callEndIdx + 1 until cleanedLines.size)
                        .firstOrNull { cleanedLines[it].trim().isNotEmpty() }
                        ?.let { cleanedLines[it].trim() }.orEmpty()
                    val isLambdaTailReturn = nextNonBlank.startsWith("},") ||
                        nextNonBlank.startsWith("})") ||
                        (nextNonBlank == "}" && (
                            prevNonBlank.contains("->") ||
                                prevNonBlank.endsWith("else {") ||
                                prevNonBlank.endsWith("try {") ||
                                Regex("""\bif\s*\(.*\)\s*\{$""").containsMatchIn(prevNonBlank)
                            ))
                    if (!isContinuation && !isLambdaTailReturn) {
                        violations += "${file.name}:$lineNo bare ignored call: $trimmed"
                    }
                }
            }
        }
        assertEquals("Protective return values must never be ignored", emptyList<String>(), violations)
    }
}

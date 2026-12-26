import com.android.build.api.artifact.SingleArtifact

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.google.services)
}

// Product names, operator line, and default theme from ky-ui's generated brand-build files.
// Brand is independent of distribution channel (owner decision, 2026-12-10):
// krotri ships Krotri Chat (play, github, fdroid); ky ships KyMessages (fdroid only).
// Refresh from ky-ui:
//   `node <ky-ui>/scripts/brand.mjs <ky-ui>/src/brand.json > app/brand-build.json`
//   `node <ky-ui>/scripts/brand.mjs <ky-ui>/src/brand-krotri.json > app/brand-build-krotri.json`
@Suppress("UNCHECKED_CAST")
fun loadBrand(fileName: String): Map<String, Any> = groovy.json.JsonSlurper().parseText(
    providers.fileContents(layout.projectDirectory.file(fileName)).asText.get(),
) as Map<String, Any>

fun safeBrandText(value: String, label: String): String = value.also {
    // U+00A0 keeps "Ky Technologies" on one line; it needs no escaping.
    require(Regex("""[\p{L}\p{N} \u00A0.,\-]+""").matches(it)) { "$label needs escaping: $it" }
}

@Suppress("UNCHECKED_CAST")
fun brandNative(brand: Map<String, Any>, product: String, key: String): String = safeBrandText(
    ((brand["products"] as Map<String, Map<String, Any>>).getValue(product).getValue("native") as Map<String, String>)
        .getValue(key),
    "$product.$key",
)

@Suppress("UNCHECKED_CAST")
fun brandString(brand: Map<String, Any>, key: String): String = safeBrandText(
    (brand["strings"] as Map<String, String>).getValue(key),
    "strings.$key",
)

fun brandDefaultThemePair(brand: Map<String, Any>, profile: String): String {
    val raw = brand["defaultTheme"] as? String ?: "system"
    return when {
        raw == "system" -> if (profile == "krotri") "heather-pair" else "busnes-pair"
        Regex("""[a-z0-9\-]+""").matches(raw) -> raw
        else -> error("invalid defaultTheme in brand profile $profile: $raw")
    }
}

val kyBrand = loadBrand("brand-build.json")
val krotriBrand = loadBrand("brand-build-krotri.json")

fun com.android.build.api.dsl.ApplicationProductFlavor.applyBrand(profile: String, brand: Map<String, Any>) {
    val productName = brandNative(brand, "kymessage", "name")
    val launcherLabel = brandNative(brand, "kymessage", "launcherLabel")
    val accountName = brandNative(brand, "kyidentity", "name")
    val operatorLine = brandString(brand, "operatorLine")
    val defaultThemePair = brandDefaultThemePair(brand, profile)
    buildConfigField("String", "BRAND_PROFILE", "\"$profile\"")
    buildConfigField("boolean", "DEFAULT_HOSTED", (profile == "krotri").toString())
    buildConfigField("String", "BRAND_NAME", "\"$productName\"")
    buildConfigField("String", "ACCOUNT_BRAND_NAME", "\"$accountName\"")
    buildConfigField("String", "OPERATOR_LINE", "\"$operatorLine\"")
    buildConfigField("String", "DEFAULT_THEME_PAIR", "\"$defaultThemePair\"")
    // Krotri's legal pages, linked above the operator line; Ky builds have none.
    buildConfigField("String", "EULA_URL", if (profile == "krotri") "\"https://krotri.com/eula.html\"" else "\"\"")
    buildConfigField("String", "PRIVACY_URL", if (profile == "krotri") "\"https://krotri.com/privacy.html\"" else "\"https://busnes.app/privacy.html\"")
    // Krotri store-reviewer pairing endpoint and pinned demo origin; Ky builds refuse KR- codes.
    buildConfigField(
        "String",
        "REVIEW_PAIR_URL",
        if (profile == "krotri") "\"https://id.demo.krotri.app/review/pair\"" else "\"\"",
    )
    buildConfigField(
        "String",
        "REVIEW_APP_ORIGIN",
        if (profile == "krotri") "\"https://chat.demo.krotri.app\"" else "\"\"",
    )
    resValue("string", "brand_name", productName)
    // Under the phone icon: launcherLabel (Chat on Play/Krotri, KyMessages on Ky).
    resValue("string", "app_name", launcherLabel)
    resValue("string", "account_brand_name", accountName)
    resValue("string", "operator_line", operatorLine)
}

// Every exported component is reachable by any app on the device. The merged manifest must
// export exactly these; checkExportedComponents<Variant> fails on anything else.
val baseAllowedExportedComponents = setOf(
    "org.kysecurity.messages.MainActivity", // launcher
    "org.kysecurity.messages.KeyringCallbackActivity", // verified HTTPS App Link callback for keyring handoff
    // Third-party; callers need the platform DUMP permission.
    "androidx.profileinstaller.ProfileInstallReceiver",
    // UnifiedPush distributor-facing surface (2026-12-11-android-call-ringing-design.md §5.2).
    "org.unifiedpush.android.connector.internal.MessagingReceiverImpl",
    "org.unifiedpush.android.connector.internal.RaiseToForegroundService",
    // Core-Telecom API 31-33 system-guarded Telecom & mute-broadcast integration (§5.5).
    "androidx.core.telecom.internal.JetpackConnectionService",
    "androidx.core.telecom.internal.MuteStateReceiver",
)

// Exported by Play (Firebase-carrying) variants ONLY; non-Play variants stay Google-free.
val playOnlyExportedComponents = setOf(
    "com.google.firebase.iid.FirebaseInstanceIdReceiver",
)

android {
    namespace = "org.kysecurity.messages"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "org.kysecurity.messages"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "org.kysecurity.messages.KyMessagesTestRunner"
        // FLAG_SECURE is unconditional unless the debug type below overrides this.
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
        // Wave 3 hosted keyring origin & issuer pins (staging buildType overrides to staging hosts).
        buildConfigField("boolean", "IS_STAGING", "false")
        buildConfigField("String", "HOSTED_ORIGIN", "\"https://chat.krotri.app\"")
        buildConfigField("String", "HOSTED_ISSUER", "\"https://id.krotri.app\"")
        manifestPlaceholders["keyringCallbackHost"] = "chat.krotri.app"
    }

    buildFeatures {
        compose = true
        buildConfig = true
        resValues = true // brand_name, app_name and operator_line, per flavor
    }

    // F-Droid rejects the Google-encrypted dependency block in an APK; Play reads it from the bundle.
    dependenciesInfo { includeInApk = false }

    flavorDimensions += listOf("brand", "channel")
    productFlavors {
        create("krotri") {
            dimension = "brand"
            isDefault = true
            applyBrand("krotri", krotriBrand)
            manifestPlaceholders["kyBrand"] = "krotri"
        }
        create("ky") {
            dimension = "brand"
            applyBrand("ky", kyBrand)
            manifestPlaceholders["kyBrand"] = "ky"
        }
        create("play") {
            dimension = "channel"
            isDefault = true
            buildConfigField("boolean", "IS_PLAY_CHANNEL", "true")
            manifestPlaceholders["kyChannel"] = "play"
        }
        create("github") {
            dimension = "channel"
            buildConfigField("boolean", "IS_PLAY_CHANNEL", "false")
            manifestPlaceholders["kyChannel"] = "github"
        }
        create("fdroid") {
            dimension = "channel"
            buildConfigField("boolean", "IS_PLAY_CHANNEL", "false")
            manifestPlaceholders["kyChannel"] = "fdroid"
        }
    }

    sourceSets {
        getByName("play") {
            java.directories += "src/play/java"
            kotlin.directories += "src/play/java"
            manifest.srcFile("src/play/AndroidManifest.xml")
        }
        getByName("github") {
            java.directories += "src/nonplay/java"
            kotlin.directories += "src/nonplay/java"
        }
        getByName("fdroid") {
            java.directories += "src/nonplay/java"
            kotlin.directories += "src/nonplay/java"
        }
    }

    signingConfigs {
        create("release") {
            val storePath = System.getenv("KY_RELEASE_STORE_FILE")
            if (!storePath.isNullOrBlank()) {
                storeFile = file(storePath)
                storePassword = System.getenv("KY_RELEASE_STORE_PASSWORD")
                keyAlias = System.getenv("KY_RELEASE_KEY_ALIAS")
                keyPassword = System.getenv("KY_RELEASE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            // Screenshot capture only: ./gradlew :app:assembleKrotriPlayDebug -PallowScreenshots=true
            val allowScreenshots = project.findProperty("allowScreenshots") == "true"
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", allowScreenshots.toString())
        }
        create("staging") {
            initWith(getByName("debug"))
            matchingFallbacks += listOf("debug")
            buildConfigField("boolean", "IS_STAGING", "true")
            buildConfigField("String", "HOSTED_ORIGIN", "\"https://chat.staging.krotri.app\"")
            buildConfigField("String", "HOSTED_ISSUER", "\"https://id.staging.krotri.app\"")
            manifestPlaceholders["keyringCallbackHost"] = "chat.staging.krotri.app"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (!System.getenv("KY_RELEASE_STORE_FILE").isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    lint {
        abortOnError = true
        fatal += listOf(
            "UnknownIssueId",
            "CheckResult",
            "ExportedService",
            "ExportedReceiver",
            "ExportedContentProvider",
            "GrantAllUris",
            "UnsafeIntentLaunch",
            "TrustAllX509TrustManager",
            "InsecureBaseConfiguration",
            "CustomX509TrustManager",
            "BadHostnameVerifier",
            "AllowBackup",
            "WorldReadableFiles",
            "WorldWriteableFiles",
            "HardcodedDebugMode",
            "ContentDescription",
            "HardcodedText",
            "LabelFor",
            "SetTextI18n",
        )
    }

    testOptions {
        unitTests.isIncludeAndroidResources = false
        unitTests.all {
            it.useJUnitPlatform()
            // Jazzer attaches its instrumentation agent and vodozemac loads its host JNI .so at run time.
            it.jvmArgs("-XX:+EnableDynamicAgentLoading", "--enable-native-access=ALL-UNNAMED")
            val hostLib = layout.buildDirectory.file("vodozemac-host/libkymessages_crypto.so").get().asFile
            if (hostLib.exists()) {
                it.systemProperty("kymessages.crypto.lib", hostLib.absolutePath)
            }
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.core.telecom)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.material)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.zxing.embedded)
    // HKDF, X-Wing (ML-KEM-768 + X25519), HybridSig (ML-DSA-65 + Ed25519), and TLS pins.
    implementation(libs.bouncycastle.bcprov)
    // E2EE voice/video calls (LiveKit SFU + bundled WebRTC FrameCryptor; Apache 2.0, no Play Services).
    implementation(libs.livekit.android)
    // Shared with livekit-android for authenticated WebSocket call signalling and custom CertFloor TLS.
    implementation(libs.okhttp)
    // Incoming-call push ringing (2026-12-11-android-call-ringing-design.md §3, §5.1):
    // Play carries Firebase Messaging; F-Droid and GitHub stay Google-free with UnifiedPush only.
    "playImplementation"(platform(libs.firebase.bom))
    "playImplementation"(libs.firebase.messaging)
    "playImplementation"(libs.kotlinx.coroutines.play.services)
    // org.unifiedpush.android:connector declares JVM `tink` (which pulls protobuf-java and
    // collides with livekit-android's protobuf-javalite). Swap in `tink-android` so RFC 8291
    // WebPush decryption (`WebPushHybridDecrypt`) works at runtime on F-Droid, GitHub, and Play.
    implementation(libs.unifiedpush.connector) {
        exclude(group = "com.google.crypto.tink", module = "tink")
    }
    implementation(libs.tink.android)

    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    testImplementation(libs.junit)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jazzer.junit)
    testRuntimeOnly(libs.junit.vintage)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(libs.org.json)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.bouncycastle.bcpkix)
    // Lint runs from its own classpath, which the root buildscript floors do not reach.
    constraints { libs.bundles.build.tool.floors.get().forEach { add("androidLintTool", it) } }
}

// RealServerTest runs only with a built kymessages binary; a different binary must not reuse results.
tasks.withType<Test>().configureEach {
    inputs.property("kymessagesServerBin", providers.environmentVariable("KYMESSAGES_SERVER_BIN").orElse(""))
}

// Only four brand × channel variants exist: krotriPlay, krotriGithub, krotriFdroid, kyFdroid.
// kyPlay and kyGithub are disabled.
androidComponents.beforeVariants { variant ->
    val brand = variant.productFlavors.firstOrNull { it.first == "brand" }?.second
    val channel = variant.productFlavors.firstOrNull { it.first == "channel" }?.second
    if (brand == "ky" && channel != "fdroid") {
        variant.enable = false
    }
}

// Non-Play variants must stay Google-free: disable google-services tasks per variant by name
// (exact KyPost-for-Android pattern).
val expectedGoogleServicesTaskNames = mutableListOf<String>()

androidComponents.onVariants { variant ->
    val channel = variant.productFlavors.firstOrNull { it.first == "channel" }?.second
    if (channel != "play") {
        val gsTask = "process${variant.name.replaceFirstChar { it.uppercase() }}GoogleServices"
        expectedGoogleServicesTaskNames += gsTask
        tasks.matching { it.name == gsTask }.configureEach { enabled = false }
    }

    val mergedManifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
    val allowed = if (channel == "play") {
        baseAllowedExportedComponents + playOnlyExportedComponents
    } else {
        baseAllowedExportedComponents
    }
    val variantName = variant.name
    val expectedCallbackHost = if (variant.buildType == "staging") {
        "chat.staging.krotri.app"
    } else {
        "chat.krotri.app"
    }
    val gate = tasks.register("checkExportedComponents${variantName.replaceFirstChar { it.uppercase() }}") {
        group = "verification"
        description = "Fails if the merged manifest exports a component outside the allowlist or leaks a wrong-environment App Link host."
        inputs.file(mergedManifest).withPropertyName("mergedManifest")
        doLast {
            val ns = "http://schemas.android.com/apk/res/android"
            val root = javax.xml.parsers.DocumentBuilderFactory.newInstance()
                .apply { isNamespaceAware = true }
                .newDocumentBuilder()
                .parse(mergedManifest.get().asFile)
                .documentElement
            val exported = listOf("activity", "activity-alias", "service", "receiver", "provider")
                .flatMap { tag ->
                    val nodes = root.getElementsByTagName(tag)
                    (0 until nodes.length).map { nodes.item(it) as org.w3c.dom.Element }
                }
                .filter { it.getAttributeNS(ns, "exported") == "true" }
                .map { it.getAttributeNS(ns, "name") }
                .toSortedSet()
            if (exported != allowed) {
                throw GradleException(
                    "Exported components must be exactly allowedExportedComponents in " +
                        "app/build.gradle.kts. Unexpected: ${exported - allowed}. " +
                        "Listed but not exported: ${allowed - exported}.",
                )
            }
            val activities = root.getElementsByTagName("activity")
            val callbackHosts = (0 until activities.length)
                .map { activities.item(it) as org.w3c.dom.Element }
                .filter { it.getAttributeNS(ns, "name") == "org.kysecurity.messages.KeyringCallbackActivity" }
                .flatMap { act ->
                    val dataNodes = act.getElementsByTagName("data")
                    (0 until dataNodes.length)
                        .map { (dataNodes.item(it) as org.w3c.dom.Element).getAttributeNS(ns, "host") }
                        .filter { it.isNotEmpty() }
                }
                .toSortedSet()
            if (callbackHosts != sortedSetOf(expectedCallbackHost)) {
                throw GradleException(
                    "KeyringCallbackActivity App Link hosts for $variantName must be exactly " +
                        "[$expectedCallbackHost], got $callbackHosts.",
                )
            }
        }
    }
    tasks.named("check") { dependsOn(gate) }
}

afterEvaluate {
    val missing = expectedGoogleServicesTaskNames.filterNot { it in tasks.names }
    if (missing.isNotEmpty()) {
        throw GradleException(
            "Expected google-services task(s) not found: $missing. Non-Play variants disable them by name.",
        )
    }
}

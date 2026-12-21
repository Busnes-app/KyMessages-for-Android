pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        // Maven Central is read first through Google's mirror: Central rate-limits shared CI
        // runners (HTTP 429), and after one refusal Gradle disables the repository for the whole
        // build. gradle/verification-metadata.xml checks every byte; Central stays as fallback.
        val centralMirror = maven("https://maven-central.storage-download.googleapis.com/maven2/") {
            name = "MavenCentralMirror"
        }
        val central = mavenCentral()
        // Kotlin plugin markers come from Maven Central (or its mirror) only. The plugin portal
        // serves different bytes for org.jetbrains.kotlin.plugin.compose, flipping verification.
        exclusiveContent {
            forRepositories(centralMirror, central)
            filter { includeGroupByRegex("org\\.jetbrains\\.kotlin.*") }
        }
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven("https://maven-central.storage-download.googleapis.com/maven2/") { name = "MavenCentralMirror" }
        mavenCentral()
        maven {
            url = uri("https://jitpack.io")
            content {
                // Scoped exclusively to livekit-android's pinned audioswitch fork.
                includeModule("com.github.davidliu", "audioswitch")
            }
        }
    }
}

rootProject.name = "KyMessages-for-Android"
include(":app")

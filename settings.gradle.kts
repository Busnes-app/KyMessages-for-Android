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
        maven("https://maven-central.storage-download.googleapis.com/maven2/") {
            name = "MavenCentralMirror"
        }
        mavenCentral()
        // Kotlin plugin markers must come from Maven Central (or its mirror), not the plugin
        // portal (which serves different bytes for org.jetbrains.kotlin.plugin.compose). Filter
        // the portal instead of using exclusiveContent so mirror + Central remain available for
        // non-Kotlin plugin dependencies (such as Bouncy Castle).
        gradlePluginPortal {
            content {
                excludeGroupByRegex("org\\.jetbrains\\.kotlin.*")
            }
        }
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

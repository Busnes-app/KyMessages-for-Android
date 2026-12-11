package org.kysecurity.messages.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy

/** One canonical origin form for keyring memory, settings comparisons and pins. */
class KeyringClassifierTest {
    private val memory = object : KeyringOriginMemory {
        val seen = mutableSetOf<String>()
        override fun isKeyring(origin: String) = KeyringOriginPolicy.normalizeOrigin(origin) in seen
        override fun remember(origin: String) {
            seen += KeyringOriginPolicy.normalizeOrigin(origin)
        }
    }
    private var answer = ServerSettings("", "Self", SignInMode.PASSWORD, false, "none", appUrl = "")
    private val classifier = KeyringClassifier({ _, _ -> answer }, memory, stagingEnabled = false)

    @Test
    fun equivalentSpellingsShareOneOriginForm() {
        val forms = listOf(
            "https://chat.example.test",
            "https://chat.example.test:443",
            "HTTPS://Chat.Example.Test/",
            "https://chat.example.test:443/",
            " https://chat.example.test/some/path ",
        )
        assertEquals(setOf("https://chat.example.test"), forms.map(KeyringOriginPolicy::normalizeOrigin).toSet())
        assertEquals("http://127.0.0.1:8080", KeyringOriginPolicy.normalizeOrigin("http://127.0.0.1:8080/"))
        assertEquals("http://127.0.0.1", KeyringOriginPolicy.normalizeOrigin("http://127.0.0.1:80"))
    }

    @Test
    fun aRememberedKeyringOriginCannotDodgeWithADefaultPortSpelling() {
        memory.remember("https://chat.example.test")
        // The server now answers "ordinary" to the same origin spelled with :443.
        assertEquals(ServerMode.KEYRING, classifier.classify("https://chat.example.test:443", null))
        assertEquals(ServerMode.KEYRING, classifier.classify("HTTPS://CHAT.EXAMPLE.TEST/", null))
    }

    @Test
    fun theCompiledInOriginIsPinnedInEverySpelling() {
        assertTrue(KeyringOriginPolicy.isPinnedHostedOrigin("https://chat.krotri.app:443/"))
        assertEquals(ServerMode.KEYRING, classifier.classify("HTTPS://chat.krotri.app:443", null))
    }

    @Test
    fun aSettingsAnswerNamingTheSameOriginInAnotherSpellingIsAccepted() {
        answer = answer.copy(appUrl = "https://chat.example.test:443/")
        assertEquals(ServerMode.ORDINARY, classifier.classify("https://chat.example.test", null))
        answer = answer.copy(appUrl = "https://elsewhere.example")
        assertEquals(ServerMode.UNKNOWN, classifier.classify("https://chat.example.test", null))
    }

    @Test
    fun aStagingBuildDeniesProductionWithoutAskingIt() {
        var fetches = 0
        val staging = KeyringClassifier({ _, _ -> fetches++; answer }, memory, stagingEnabled = true)
        // Fresh memory, and production would answer "ordinary": still denied, never ordinary.
        assertEquals(ServerMode.DENIED, staging.classify("https://chat.krotri.app", null))
        assertEquals(ServerMode.DENIED, staging.classify("HTTPS://chat.krotri.app:443/", null))
        assertEquals("production is never contacted", 0, fetches)
        assertTrue(memory.seen.isEmpty())
    }

    @Test
    fun aStagingBuildDeniesAServerNamingTheProductionIssuer() {
        val staging = KeyringClassifier({ _, _ -> answer }, memory, stagingEnabled = true)
        answer = answer.copy(signInMode = SignInMode.HOSTED, keyring = org.kysecurity.messages.core.KeyringServerConfig("https://id.krotri.app", "kymessages", "x"))
        assertEquals(ServerMode.DENIED, staging.classify("https://chat.example.test", null))
    }
}

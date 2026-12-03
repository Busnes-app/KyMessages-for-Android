package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class VodozemacTest {
    private fun randomKey32(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    @Test
    fun accountSigningOneTimeKeysAndPickleRoundTrip() {
        val key = randomKey32()
        val pickled: String
        val ed: String
        val curve: String
        val sig: String
        VodozemacAccount.create().use { acct ->
            ed = acct.ed25519
            curve = acct.curve25519
            assertTrue(acct.maxOneTimeKeys > 0)
            sig = acct.sign("kymessages.device.v1\nu1\nd1\n$curve\n$ed")
            assertTrue(Vodozemac.verifyEd25519(ed, "kymessages.device.v1\nu1\nd1\n$curve\n$ed", sig))
            assertFalse(Vodozemac.verifyEd25519(ed, "tampered", sig))

            acct.generateOneTimeKeys(5)
            assertEquals(5, acct.oneTimeKeys().size)
            acct.generateFallbackKey()
            assertEquals(1, acct.fallbackKey().size)
            acct.markKeysAsPublished()
            assertTrue(acct.oneTimeKeys().isEmpty())
            assertTrue(acct.fallbackKey().isEmpty())
            pickled = acct.pickle(key)
        }
        VodozemacAccount.fromPickle(pickled, key).use { restored ->
            assertEquals(ed, restored.ed25519)
            assertEquals(curve, restored.curve25519)
        }
        assertThrows(IllegalStateException::class.java) {
            VodozemacAccount.fromPickle(pickled, randomKey32())
        }
    }

    @Test
    fun olmAndMegolmFullRoundTripWithExportAndPickle() {
        val pickleKey = randomKey32()
        VodozemacAccount.create().use { alice ->
            VodozemacAccount.create().use { bob ->
                bob.generateOneTimeKeys(1)
                val bobOtk = bob.oneTimeKeys().values.first()
                bob.markKeysAsPublished()

                alice.createOutboundSession(bob.curve25519, bobOtk).use { aliceOlm ->
                    val preKeyMsg = aliceOlm.encrypt("room-key-payload")
                    assertEquals(0, preKeyMsg.type)

                    val inbound = bob.createInboundSession(alice.curve25519, preKeyMsg.ciphertext)
                    assertEquals("room-key-payload", inbound.plaintext)
                    inbound.session.use { bobOlm ->
                        assertEquals(aliceOlm.sessionId, bobOlm.sessionId)
                        val reply = bobOlm.encrypt("ack")
                        assertEquals(1, reply.type)
                        assertEquals("ack", aliceOlm.decrypt(reply.type, reply.ciphertext))

                        val pickledSession = bobOlm.pickle(pickleKey)
                        VodozemacSession.fromPickle(pickledSession, pickleKey).use { restoredOlm ->
                            val followUp = aliceOlm.encrypt("next")
                            assertEquals("next", restoredOlm.decrypt(followUp.type, followUp.ciphertext))
                        }
                    }
                }
            }
        }

        VodozemacGroupSession.create().use { out ->
            val sessionKey = out.sessionKey
            val sessionId = out.sessionId
            assertEquals(0L, out.messageIndex)
            val ct0 = out.encrypt("""{"room_id":"r1","type":"text","body":"hello"}""")
            val ct1 = out.encrypt("""{"room_id":"r1","type":"text","body":"world"}""")
            assertEquals(2L, out.messageIndex)

            val exported: String
            VodozemacInboundGroupSession.fromSessionKey(sessionKey).use { inb ->
                assertEquals(sessionId, inb.sessionId)
                assertEquals(0L, inb.firstKnownIndex)
                val d0 = inb.decrypt(ct0)
                assertEquals(0L, d0.messageIndex)
                assertTrue(d0.plaintext.contains("hello"))
                val d1 = inb.decrypt(ct1)
                assertEquals(1L, d1.messageIndex)
                assertTrue(d1.plaintext.contains("world"))
                exported = inb.exportAtFirstKnownIndex()
            }

            VodozemacInboundGroupSession.importExported(exported).use { restored ->
                assertEquals(sessionId, restored.sessionId)
                val d0 = restored.decrypt(ct0)
                assertEquals(0L, d0.messageIndex)
                assertTrue(d0.plaintext.contains("hello"))
            }
        }
    }
}

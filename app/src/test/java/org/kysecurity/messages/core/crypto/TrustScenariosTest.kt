package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Runs every scenario from `KyMessages-Native/agent-skill/tests/trust_scenarios.json`
 * (bundled under `src/test/resources/e2eeid/trust_scenarios.json`) through [TrustEvaluator]
 * and verifies that every `expect` field matches verbatim.
 */
class TrustScenariosTest {
    private val tenantId = "tenant_test"
    private val dana = "a_dana"
    private val danaBot = "bot_dana"

    private data class SignedDevice(
        val deviceId: String,
        val account: VodozemacAccount,
        val xwingPriv: XWing.PrivateKey?,
        val recordV3: DeviceKeyRecord?,
        val recordV2: DeviceKeyRecord,
    )

    private fun makeMaster(): Pair<HybridSig.PrivateKey, MasterKeyRecord> {
        val priv = HybridSig.generate()
        val pub = priv.publicKey
        val selfSig = priv.sign(E2eeId.DOMAIN_MASTER, E2eeId.masterSelfMessage(tenantId, dana, pub))
        val rec = MasterKeyRecord(
            version = 1L,
            masterKey = E2eeId.encodeBase64(pub.bytes),
            selfSignature = E2eeId.encodeBase64(selfSig),
        )
        return priv to rec
    }

    private fun makeDevice(
        userId: String,
        deviceId: String,
        masterPriv: HybridSig.PrivateKey,
        withXWing: Boolean,
    ): SignedDevice {
        val acct = VodozemacAccount.create()
        val curve = acct.curve25519
        val ed = acct.ed25519
        val selfSig = acct.sign(TrustEvaluator.deviceSelfSignedString(userId, deviceId, curve, ed))
        val v2Sig = masterPriv.sign(
            E2eeId.DOMAIN_DEVICE,
            E2eeId.deviceMessage(tenantId, userId, deviceId, curve, ed),
        )
        val recV2 = DeviceKeyRecord(
            deviceId = deviceId,
            curve25519 = curve,
            ed25519 = ed,
            signature = selfSig,
            masterSignature = E2eeId.encodeBase64(v2Sig),
            xwingKey = "",
        )
        if (!withXWing) {
            return SignedDevice(deviceId, acct, null, null, recV2)
        }
        val xw = XWing.generate()
        val xwB64 = E2eeId.encodeBase64(xw.publicKey.bytes)
        val v3Sig = masterPriv.sign(
            E2eeId.DOMAIN_DEVICE_V3,
            E2eeId.deviceMessageV3(tenantId, userId, deviceId, curve, ed, xw.publicKey.bytes),
        )
        val recV3 = DeviceKeyRecord(
            deviceId = deviceId,
            curve25519 = curve,
            ed25519 = ed,
            signature = selfSig,
            masterSignature = E2eeId.encodeBase64(v3Sig),
            xwingKey = xwB64,
        )
        return SignedDevice(deviceId, acct, xw, recV3, recV2)
    }

    private fun signList(
        masterPriv: HybridSig.PrivateKey,
        version: Long,
        epoch: Long,
        deviceIds: List<String>,
    ): SignedDeviceList {
        val sig = masterPriv.sign(
            E2eeId.DOMAIN_DEVICE_LIST,
            E2eeId.deviceListMessage(tenantId, dana, version, epoch, deviceIds),
        )
        return SignedDeviceList(epoch = epoch, deviceIds = deviceIds, signature = E2eeId.encodeBase64(sig))
    }

    private fun signBotList(
        masterPriv: HybridSig.PrivateKey,
        version: Long,
        epoch: Long,
        devices: List<E2eeId.BotDevice>,
    ): BotDeviceListRecord {
        val domain = E2eeId.botDevicesDomain(devices)
        val msg = E2eeId.botDevicesMessage(tenantId, dana, version, danaBot, epoch, devices)
        val sig = masterPriv.sign(domain, msg)
        return BotDeviceListRecord(
            ownerUserId = dana,
            version = version,
            epoch = epoch,
            devices = devices,
            signature = E2eeId.encodeBase64(sig),
        )
    }

    @Test
    fun allSharedTrustScenariosPass() {
        val stream = javaClass.classLoader!!.getResourceAsStream("e2eeid/trust_scenarios.json")
            ?: error("Missing e2eeid/trust_scenarios.json")
        val root = JSONObject(stream.bufferedReader().readText())
        val scenarios = root.getJSONArray("scenarios")
        assertTrue("expected scenarios", scenarios.length() >= 12)

        for (i in 0 until scenarios.length()) {
            val item = scenarios.getJSONObject(i)
            val name = item.getString("name")
            val expect = item.getJSONObject("expect")
            val actual = runScenario(name)
            val keys = expect.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                assertEquals(
                    "Scenario '$name' field '$k' mismatch",
                    expect.getBoolean(k),
                    actual[k],
                )
            }
        }
    }

    private fun runScenario(name: String): Map<String, Boolean> {
        val (masterPriv, masterBase) = makeMaster()
        val d1 = makeDevice(dana, "d1", masterPriv, withXWing = name != "pq_legacy_device")
        val d2 = makeDevice(dana, "d2", masterPriv, withXWing = true)
        val botAcct = VodozemacAccount.create()
        val botXw = XWing.generate()
        val botDevPq = E2eeId.BotDevice("bd1", botAcct.curve25519, botAcct.ed25519, E2eeId.encodeBase64(botXw.publicKey.bytes))
        val botDevLegacy = E2eeId.BotDevice("bd1", botAcct.curve25519, botAcct.ed25519, "")

        val state = TrustState()

        try {
            return when (name) {
                "removal_seen_late" -> {
                    val listOld = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    val listNew = signList(masterPriv, 1, 2, listOf("d1"))
                    val b1 = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!, d2.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = listOld)),
                    )
                    val b2 = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = emptyMap(),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = listNew)),
                        botDevices = mapOf(danaBot to signBotList(masterPriv, 1, 1, listOf(botDevPq))),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana, danaBot), listOf(b1, b2), state)
                    ev.commitTo(state)
                    mapOf(
                        "d1_gets_key" to ev.trustedTargets.any { it.userId == dana && it.deviceId == "d1" },
                        "d2_gets_key" to ev.trustedTargets.any { it.userId == dana && it.deviceId == "d2" },
                    )
                }

                "stale_list_in_later_batch" -> {
                    val listOld = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    val listNew = signList(masterPriv, 1, 2, listOf("d1"))
                    val b1 = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!, d2.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = listNew)),
                    )
                    val b2 = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = emptyMap(),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = listOld)),
                        botDevices = mapOf(danaBot to signBotList(masterPriv, 1, 1, listOf(botDevPq))),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana, danaBot), listOf(b1, b2), state)
                    ev.commitTo(state)
                    mapOf(
                        "d1_gets_key" to ev.trustedTargets.any { it.userId == dana && it.deviceId == "d1" },
                        "d2_gets_key" to ev.trustedTargets.any { it.userId == dana && it.deviceId == "d2" },
                    )
                }

                "identity_conflict_across_batches" -> {
                    state.pinnedMasters[dana] = E2eeId.fingerprintHex(masterPriv.publicKey)
                    val (otherPriv, otherBase) = makeMaster()
                    val list1 = signList(masterPriv, 1, 1, listOf("d1"))
                    val list2 = signList(otherPriv, 1, 1, listOf("d1"))
                    val b1 = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list1)),
                    )
                    val b2 = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = emptyMap(),
                        masterKeys = mapOf(dana to otherBase.copy(deviceList = list2)),
                        botDevices = mapOf(danaBot to signBotList(otherPriv, 1, 1, listOf(botDevPq))),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana, danaBot), listOf(b1, b2), state)
                    ev.commitTo(state)
                    assertTrue(dana in ev.blockedUsers)
                    mapOf(
                        "d1_gets_key" to ev.trustedTargets.any { it.userId == dana && it.deviceId == "d1" },
                        "bot_gets_key" to ev.trustedTargets.any { it.userId == danaBot },
                    )
                }

                "delisted_fresh_mail" -> {
                    // Dana's active list only contains d1; server refuses fresh to-device send from d2.
                    val activeList = signList(masterPriv, 1, 2, listOf("d1"))
                    val serverAcceptsSend = "d2" in activeList.deviceIds
                    val readable = serverAcceptsSend && TrustEvaluator.verifySendTimeCrossSignature(
                        tenantId, dana, d2.recordV3!!, masterPriv.publicKey, state,
                    )
                    mapOf("sent" to serverAcceptsSend, "readable" to readable)
                }

                "delisted_delayed_mail" -> {
                    // d2 was listed when it sent the room key; Dana later removes d2 before recipient reads it.
                    val sendTimeList = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    val sent = "d2" in sendTimeList.deviceIds
                    // Later, d2 is removed from the active list, but its cross-signature under Dana's pinned
                    // master key still verifies for already-delivered mail (owner decision 28 Nov 2026).
                    val readable = sent && TrustEvaluator.verifySendTimeCrossSignature(
                        tenantId, dana, d2.recordV3!!, masterPriv.publicKey, state,
                    )
                    mapOf("sent" to sent, "readable" to readable)
                }

                "pq_key_stripped" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    val strippedD1 = d1.recordV3!!.copy(xwingKey = "")
                    val batch = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(strippedD1, d2.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana), listOf(batch), state)
                    mapOf(
                        "d1_gets_key" to ev.trustedTargets.any { it.deviceId == "d1" },
                        "d2_gets_key" to ev.trustedTargets.any { it.deviceId == "d2" },
                    )
                }

                "pq_key_swapped" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    val attackerXw = XWing.generate()
                    val swappedD1 = d1.recordV3!!.copy(xwingKey = E2eeId.encodeBase64(attackerXw.publicKey.bytes))
                    val batch = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(swappedD1, d2.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana), listOf(batch), state)
                    mapOf(
                        "d1_gets_key" to ev.trustedTargets.any { it.deviceId == "d1" },
                        "d2_gets_key" to ev.trustedTargets.any { it.deviceId == "d2" },
                    )
                }

                "pq_downgrade_after_seen" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    // First observation: sender sees d1 with its X-Wing key and commits it.
                    val first = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!, d2.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                    )
                    TrustEvaluator.evaluate(tenantId, listOf(dana), listOf(first), state).commitTo(state)

                    // Second observation: server lists d1 with valid v2 cross-signature and no X-Wing key.
                    val downgraded = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV2, d2.recordV3)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana), listOf(downgraded), state)
                    mapOf(
                        "d1_gets_key" to ev.trustedTargets.any { it.deviceId == "d1" },
                        "d2_gets_key" to ev.trustedTargets.any { it.deviceId == "d2" },
                    )
                }

                "pq_legacy_device" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1", "d2"))
                    val batch = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV2, d2.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(dana), listOf(batch), state)
                    val targetD1 = ev.trustedTargets.firstOrNull { it.deviceId == "d1" }
                    assertEquals(null, targetD1?.xwingKey)
                    mapOf(
                        "d1_gets_key" to (targetD1 != null),
                        "d2_gets_key" to ev.trustedTargets.any { it.deviceId == "d2" && it.xwingKey != null },
                    )
                }

                "pq_bot_key_stripped" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1"))
                    val signedBot = signBotList(masterPriv, 1, 1, listOf(botDevPq))
                    val strippedBot = signedBot.copy(devices = listOf(botDevLegacy))
                    val batch = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                        botDevices = mapOf(danaBot to strippedBot),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(danaBot), listOf(batch), state)
                    mapOf("bot_gets_key" to ev.trustedTargets.any { it.userId == danaBot })
                }

                "pq_bot_downgrade_after_seen" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1"))
                    val first = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                        botDevices = mapOf(danaBot to signBotList(masterPriv, 1, 1, listOf(botDevPq))),
                    )
                    TrustEvaluator.evaluate(tenantId, listOf(danaBot), listOf(first), state).commitTo(state)

                    val downgraded = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                        botDevices = mapOf(danaBot to signBotList(masterPriv, 1, 2, listOf(botDevLegacy))),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(danaBot), listOf(downgraded), state)
                    mapOf("bot_gets_key" to ev.trustedTargets.any { it.userId == danaBot })
                }

                "pq_bot_legacy" -> {
                    val list = signList(masterPriv, 1, 1, listOf("d1"))
                    val batch = KeyQueryBatch(
                        tenantId = tenantId,
                        devices = mapOf(dana to listOf(d1.recordV3!!)),
                        masterKeys = mapOf(dana to masterBase.copy(deviceList = list)),
                        botDevices = mapOf(danaBot to signBotList(masterPriv, 1, 1, listOf(botDevLegacy))),
                    )
                    val ev = TrustEvaluator.evaluate(tenantId, listOf(danaBot), listOf(batch), state)
                    val target = ev.trustedTargets.firstOrNull { it.userId == danaBot }
                    assertEquals(null, target?.xwingKey)
                    mapOf("bot_gets_key" to (target != null))
                }

                else -> error("Unhandled trust scenario: $name")
            }
        } finally {
            d1.account.close()
            d2.account.close()
            botAcct.close()
        }
    }
}

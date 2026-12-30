package org.kysecurity.messages.core.crypto

/**
 * Stage-then-commit E2EE trust evaluation matching `KyMessages-Native` spec §3.1, §3.2, §8
 * and `agent-skill/tests/trust_scenarios.json`.
 *
 * All key-query batches for a lookup are collected before anything is decided or committed:
 * 1. Each user's master key must self-verify and stay identical across every batch.
 * 2. Device lists enforce monotonic high-water marks per `(tenant, user, fingerprint, version)`
 *    with rollback and same-epoch fork detection. While the server shows an older list or none for
 *    somebody else, the newest list this device has seen goes on counting.
 * 3. Devices are trusted only when listed on their user's final signed list, self-signed
 *    (`kymessages.device.v1`), and cross-signed by the final master key (`v3` with X-Wing key,
 *    or `v2` only if never seen with an X-Wing key).
 * 4. Bot devices are trusted only on their pinned owner's final signed bot-device list (`v1`/`v2`),
 *    with the same no-downgrade `pqk:` rule.
 */
data class DeviceKeyRecord(
    val deviceId: String,
    val curve25519: String,
    val ed25519: String,
    val signature: String,
    val masterSignature: String = "",
    val xwingKey: String = "",
)

data class SignedDeviceList(
    val epoch: Long,
    val deviceIds: List<String>,
    val signature: String,
)

data class MasterKeyRecord(
    val version: Long,
    val masterKey: String,
    val selfSignature: String,
    val deviceList: SignedDeviceList? = null,
)

data class BotDeviceListRecord(
    val ownerUserId: String,
    val version: Long,
    val epoch: Long,
    val devices: List<E2eeId.BotDevice>,
    val signature: String,
)

data class KeyQueryBatch(
    val tenantId: String,
    val devices: Map<String, List<DeviceKeyRecord>>,
    val masterKeys: Map<String, MasterKeyRecord>,
    val botDevices: Map<String, BotDeviceListRecord> = emptyMap(),
)

/**
 * The newest signed list seen. [deviceIds] and [signature] are that list itself, null for a mark that was
 * written before lists were kept; [removed] are the devices that earlier lists had and it no longer has.
 */
data class ListHighWaterMark(
    val epoch: Long,
    val digest: String,
    val forked: Boolean = false,
    val deviceIds: List<String>? = null,
    val signature: String = "",
    val removed: List<String> = emptyList(),
) {
    companion object {
        /** Above this distance in epochs, IDs missing in the newer list say nothing about a removal, except this device's own. */
        private const val LIST_JUMP = 1_000L
        private const val REMOVED_MAX = 200

        /** [mark] after [list], whose signature the caller has checked, was seen. [own] are this device's IDs, for its user's list. */
        fun after(mark: ListHighWaterMark?, list: SignedDeviceList, own: Set<String> = emptySet()): ListHighWaterMark {
            val digest = E2eeId.deviceListDigest(list.deviceIds)
            return when {
                mark == null -> ListHighWaterMark(list.epoch, digest, deviceIds = list.deviceIds, signature = list.signature)
                list.epoch < mark.epoch -> mark
                list.epoch == mark.epoch && digest != mark.digest -> mark.copy(forked = true)
                list.epoch == mark.epoch ->
                    if (mark.deviceIds == null) mark.copy(deviceIds = list.deviceIds, signature = list.signature) else mark
                else -> {
                    val near = list.epoch - mark.epoch < LIST_JUMP
                    val gone = mark.deviceIds.orEmpty().filter { it !in list.deviceIds && (near || it in own) }
                    ListHighWaterMark(
                        epoch = list.epoch,
                        digest = digest,
                        deviceIds = list.deviceIds,
                        signature = list.signature,
                        removed = (mark.removed + gone).distinct().takeLast(REMOVED_MAX),
                    )
                }
            }
        }
    }
}

data class PendingIdentityChange(
    val userId: String,
    val pinnedFingerprint: String,
    val candidateFingerprint: String,
)

data class TrustedTarget(
    val userId: String,
    val deviceId: String,
    val curve25519: String,
    val ed25519: String,
    val xwingKey: String?,
    val isBot: Boolean,
)

/** Mutable persistent trust state committed only after a full stage-then-commit evaluation. */
class TrustState(
    val pinnedMasters: MutableMap<String, String> = LinkedHashMap(),
    val pendingChanges: MutableMap<String, PendingIdentityChange> = LinkedHashMap(),
    val listMarks: MutableMap<String, ListHighWaterMark> = LinkedHashMap(),
    val botOwners: MutableMap<String, String> = LinkedHashMap(),
    val botListMarks: MutableMap<String, ListHighWaterMark> = LinkedHashMap(),
    /** Maps `"$userId\n$deviceId"` -> pinned X-Wing public key (unpadded base64). */
    val pqKeys: MutableMap<String, String> = LinkedHashMap(),
) {
    fun pqKey(userId: String, deviceId: String): String? = pqKeys["$userId\n$deviceId"]
}

/** A person's accepted identity key, and every device their current signed list names. */
data class SignedList(val master: HybridSig.PublicKey, val listed: Set<String>)

data class TrustEvaluation(
    val trustedTargets: List<TrustedTarget>,
    val blockedUsers: Set<String>,
    val newMasterPins: Map<String, String>,
    val newPendingChanges: Map<String, PendingIdentityChange>,
    val newListMarks: Map<String, ListHighWaterMark>,
    val newBotOwners: Map<String, String>,
    val newBotListMarks: Map<String, ListHighWaterMark>,
    val newPqKeys: Map<String, String>,
    /** By person, only where the server showed the newest list this device knows of. */
    val signedLists: Map<String, SignedList> = emptyMap(),
) {
    fun commitTo(state: TrustState) {
        state.pinnedMasters.putAll(newMasterPins)
        state.pendingChanges.putAll(newPendingChanges)
        state.listMarks.putAll(newListMarks)
        state.botOwners.putAll(newBotOwners)
        state.botListMarks.putAll(newBotListMarks)
        state.pqKeys.putAll(newPqKeys)
    }
}

object TrustEvaluator {
    fun isBotUser(userId: String): Boolean = userId.startsWith("bot_")

    fun deviceSelfSignedString(
        userId: String,
        deviceId: String,
        curve25519: String,
        ed25519: String,
    ): String = "kymessages.device.v1\n$userId\n$deviceId\n$curve25519\n$ed25519"

    fun oneTimeKeySignedString(
        userId: String,
        deviceId: String,
        keyId: String,
        key: String,
    ): String = "kymessages.otk.v1\n$userId\n$deviceId\n$keyId\n$key"

    /**
     * Evaluates one or more [KeyQueryBatch]es belonging to [expectedTenantId] in a single
     * stage-then-commit pass. Call [TrustEvaluation.commitTo] only if the caller accepts the result.
     * [selfUserId] is this device's user: their own list has to be the current one. [selfDevices] are this device's IDs.
     */
    fun evaluate(
        expectedTenantId: String,
        recipientUserIds: List<String>,
        batches: List<KeyQueryBatch>,
        state: TrustState,
        selfUserId: String? = null,
        selfDevices: Set<String> = emptySet(),
    ): TrustEvaluation {
        require(batches.all { it.tenantId == expectedTenantId }) {
            "Key query tenant mismatch (expected $expectedTenantId)"
        }

        val blocked = LinkedHashSet<String>()
        val stagedMasterPins = LinkedHashMap<String, String>()
        val stagedPending = LinkedHashMap<String, PendingIdentityChange>()
        val stagedListMarks = LinkedHashMap<String, ListHighWaterMark>()
        val stagedBotOwners = LinkedHashMap<String, String>()
        val stagedBotListMarks = LinkedHashMap<String, ListHighWaterMark>()
        val stagedPqKeys = LinkedHashMap<String, String>()

        // 1. Collect master keys across all batches and check consistency + self-signature.
        val masterByUser = LinkedHashMap<String, Pair<MasterKeyRecord, HybridSig.PublicKey>>()
        val fpByUser = LinkedHashMap<String, String>()
        val allListsByUser = LinkedHashMap<String, MutableList<Pair<Long, SignedDeviceList>>>()
        val devicesByUser = LinkedHashMap<String, LinkedHashMap<String, DeviceKeyRecord>>()
        val botListsByBot = LinkedHashMap<String, MutableList<BotDeviceListRecord>>()

        for (batch in batches) {
            for ((uid, devs) in batch.devices) {
                val map = devicesByUser.getOrPut(uid) { LinkedHashMap() }
                for (d in devs) map[d.deviceId] = d
            }
            for ((botId, bl) in batch.botDevices) {
                botListsByBot.getOrPut(botId) { ArrayList() }.add(bl)
            }
            for ((uid, rec) in batch.masterKeys) {
                if (uid in blocked) continue
                val parsedPub = parseAndVerifyMaster(expectedTenantId, uid, rec)
                if (parsedPub == null) {
                    blocked += uid
                    masterByUser.remove(uid)
                    continue
                }
                val fp = E2eeId.fingerprintHex(parsedPub)
                val existingFp = fpByUser[uid]
                if (existingFp != null && existingFp != fp) {
                    // Conflicting identity across batches.
                    blocked += uid
                    masterByUser.remove(uid)
                    val pinned = state.pinnedMasters[uid]
                    if (pinned != null) {
                        val otherFp = if (fp != pinned) fp else existingFp
                        stagedPending[uid] = PendingIdentityChange(uid, pinned, otherFp)
                    }
                    continue
                }
                fpByUser[uid] = fp
                val prev = masterByUser[uid]
                if (prev == null || rec.version > prev.first.version) {
                    masterByUser[uid] = rec to parsedPub
                }
                rec.deviceList?.let { allListsByUser.getOrPut(uid) { ArrayList() }.add(rec.version to it) }
            }
        }

        // 2. Check TOFU pins and pending changes for every human user observed.
        val finalMaster = LinkedHashMap<String, Pair<MasterKeyRecord, HybridSig.PublicKey>>()
        for ((uid, pair) in masterByUser) {
            if (uid in blocked) continue
            val (_, pub) = pair
            val fp = E2eeId.fingerprintHex(pub)
            val existingPending = state.pendingChanges[uid]
            if (existingPending != null) {
                blocked += uid
                if (fp != existingPending.pinnedFingerprint) {
                    stagedPending[uid] = existingPending.copy(candidateFingerprint = fp)
                }
                continue
            }
            val pinned = state.pinnedMasters[uid]
            if (pinned != null) {
                if (pinned != fp) {
                    blocked += uid
                    stagedPending[uid] = PendingIdentityChange(uid, pinned, fp)
                    continue
                }
            } else {
                stagedMasterPins[uid] = fp
            }
            finalMaster[uid] = pair
        }

        // 3. Evaluate final signed device list per human user (monotonic epoch, no rollback/fork).
        val finalDeviceIdsByUser = LinkedHashMap<String, Set<String>>()
        val signedLists = LinkedHashMap<String, SignedList>()
        for ((uid, pair) in finalMaster) {
            val (masterRec, pub) = pair
            val fp = E2eeId.fingerprintHex(pub)
            val markKey = "$expectedTenantId\n$uid\n$fp\n${masterRec.version}"
            var mark = state.listMarks[markKey]
            val observed = allListsByUser[uid].orEmpty()

            // Verify every validly signed list and advance the high-water mark to the newest epoch.
            var bestValid: SignedDeviceList? = null
            var bad = false
            var invalid = false
            for ((ver, list) in observed) {
                if (ver != masterRec.version) continue
                if (!verifyDeviceList(expectedTenantId, uid, masterRec.version, list, pub)) {
                    invalid = true
                    continue
                }
                if (mark?.epoch == list.epoch && mark.digest != E2eeId.deviceListDigest(list.deviceIds)) bad = true
                mark = ListHighWaterMark.after(mark, list, if (uid == selfUserId) selfDevices else emptySet())
                if (bestValid == null || list.epoch > bestValid.epoch) {
                    bestValid = list
                }
            }

            if (mark != null) {
                stagedListMarks[markKey] = mark
            }
            val ids = when {
                bad || mark == null || mark.forked -> null
                bestValid != null && bestValid.epoch == mark.epoch -> bestValid.deviceIds
                // The server shows an older list, or none. A list that isn't signed is neither.
                uid == selfUserId || (bestValid == null && invalid) -> null
                else -> mark.deviceIds
            }
            if (ids == null) {
                blocked += uid
                continue
            }
            finalDeviceIdsByUser[uid] = ids.filterTo(LinkedHashSet()) { it !in mark!!.removed }
            // As signed: a device that was taken off and is named again is on it.
            if (bestValid != null && bestValid.epoch == mark!!.epoch) signedLists[uid] = SignedList(pub, bestValid.deviceIds.toSet())
        }

        // 4. Collect trusted targets for every requested recipient (humans and bots).
        val targets = ArrayList<TrustedTarget>()
        for (uid in recipientUserIds.distinct()) {
            if (isBotUser(uid)) {
                val botTargets = evaluateBot(
                    tenantId = expectedTenantId,
                    botId = uid,
                    observedLists = botListsByBot[uid].orEmpty(),
                    finalMaster = finalMaster,
                    blockedUsers = blocked,
                    state = state,
                    stagedBotOwners = stagedBotOwners,
                    stagedBotListMarks = stagedBotListMarks,
                    stagedPqKeys = stagedPqKeys,
                )
                targets.addAll(botTargets)
            } else {
                if (uid in blocked) continue
                val pair = finalMaster[uid] ?: continue
                val (_, pub) = pair
                val allowedIds = finalDeviceIdsByUser[uid] ?: continue
                val devs = devicesByUser[uid] ?: continue
                for (devId in allowedIds.sorted()) {
                    val dev = devs[devId] ?: continue
                    val target = verifyHumanDevice(
                        tenantId = expectedTenantId,
                        userId = uid,
                        device = dev,
                        masterPub = pub,
                        state = state,
                        stagedPqKeys = stagedPqKeys,
                    ) ?: continue
                    targets += target
                }
            }
        }

        return TrustEvaluation(
            trustedTargets = targets,
            blockedUsers = blocked,
            newMasterPins = stagedMasterPins,
            newPendingChanges = stagedPending,
            newListMarks = stagedListMarks,
            newBotOwners = stagedBotOwners,
            newBotListMarks = stagedBotListMarks,
            newPqKeys = stagedPqKeys,
            signedLists = signedLists,
        )
    }

    /** Whether the identity [master] signed [device], by the rules for a listed device but whether or not it is on the list. */
    fun isSignedBy(master: HybridSig.PublicKey, tenantId: String, userId: String, device: DeviceKeyRecord, state: TrustState): Boolean =
        verifyHumanDevice(tenantId, userId, device, master, state, stagedPqKeys = HashMap()) != null

    private fun verifyHumanDevice(
        tenantId: String,
        userId: String,
        device: DeviceKeyRecord,
        masterPub: HybridSig.PublicKey,
        state: TrustState,
        stagedPqKeys: MutableMap<String, String>,
    ): TrustedTarget? {
        if (!Vodozemac.verifyEd25519(
                device.ed25519,
                deviceSelfSignedString(userId, device.deviceId, device.curve25519, device.ed25519),
                device.signature,
            )
        ) {
            return null
        }
        if (device.masterSignature.isEmpty()) return null
        val sig = try {
            E2eeId.decodeBase64(device.masterSignature)
        } catch (_: Exception) {
            return null
        }
        val pqSlot = "$userId\n${device.deviceId}"
        val knownPq = state.pqKeys[pqSlot] ?: stagedPqKeys[pqSlot]

        return if (device.xwingKey.isNotEmpty()) {
            val xw = try {
                XWing.parsePublicKey(E2eeId.decodeBase64(device.xwingKey))
            } catch (_: Exception) {
                return null
            }
            if (knownPq != null && knownPq != device.xwingKey) return null
            val okV3 = masterPub.verify(
                E2eeId.DOMAIN_DEVICE_V3,
                E2eeId.deviceMessageV3(tenantId, userId, device.deviceId, device.curve25519, device.ed25519, xw.bytes),
                sig,
            )
            if (!okV3) return null
            stagedPqKeys[pqSlot] = device.xwingKey
            TrustedTarget(
                userId = userId,
                deviceId = device.deviceId,
                curve25519 = device.curve25519,
                ed25519 = device.ed25519,
                xwingKey = device.xwingKey,
                isBot = false,
            )
        } else {
            // No downgrade: a device once seen with an X-Wing key is never accepted without it.
            if (knownPq != null) return null
            val okV2 = masterPub.verify(
                E2eeId.DOMAIN_DEVICE,
                E2eeId.deviceMessage(tenantId, userId, device.deviceId, device.curve25519, device.ed25519),
                sig,
            )
            if (!okV2) return null
            TrustedTarget(
                userId = userId,
                deviceId = device.deviceId,
                curve25519 = device.curve25519,
                ed25519 = device.ed25519,
                xwingKey = null,
                isBot = false,
            )
        }
    }

    private fun evaluateBot(
        tenantId: String,
        botId: String,
        observedLists: List<BotDeviceListRecord>,
        finalMaster: Map<String, Pair<MasterKeyRecord, HybridSig.PublicKey>>,
        blockedUsers: Set<String>,
        state: TrustState,
        stagedBotOwners: MutableMap<String, String>,
        stagedBotListMarks: MutableMap<String, ListHighWaterMark>,
        stagedPqKeys: MutableMap<String, String>,
    ): List<TrustedTarget> {
        if (observedLists.isEmpty()) return emptyList()
        val owners = observedLists.map { it.ownerUserId }.toSet()
        if (owners.size != 1) return emptyList()
        val ownerId = owners.single()
        val pinnedOwner = state.botOwners[botId]
        if (pinnedOwner != null && pinnedOwner != ownerId) return emptyList()
        if (ownerId in blockedUsers) return emptyList()
        val (ownerMasterRec, ownerPub) = finalMaster[ownerId] ?: return emptyList()
        val ownerFp = E2eeId.fingerprintHex(ownerPub)
        val markKey = "$tenantId\n$botId\n$ownerId\n$ownerFp\n${ownerMasterRec.version}"
        var mark = state.botListMarks[markKey]
        var best: BotDeviceListRecord? = null

        for (list in observedLists) {
            if (list.version != ownerMasterRec.version) continue
            if (!verifyBotDeviceList(tenantId, botId, list, ownerPub)) continue
            val digest = E2eeId.hash(
                "kymessages.bot-devices",
                *list.devices.flatMap { listOf(it.deviceId, it.curve25519, it.ed25519, it.xwingKey) }.toTypedArray(),
            )
            if (mark == null) {
                mark = ListHighWaterMark(list.epoch, digest, forked = false)
            } else if (list.epoch > mark.epoch) {
                mark = ListHighWaterMark(list.epoch, digest, forked = false)
            } else if (list.epoch == mark.epoch && digest != mark.digest) {
                mark = mark.copy(forked = true)
            }
            if (best == null || list.epoch > best.epoch) {
                best = list
            }
        }

        if (mark != null) stagedBotListMarks[markKey] = mark
        if (mark == null || mark.forked || best == null || best.epoch < mark.epoch) return emptyList()
        if (pinnedOwner == null) stagedBotOwners[botId] = ownerId

        val out = ArrayList<TrustedTarget>()
        for (d in best.devices) {
            val pqSlot = "$botId\n${d.deviceId}"
            val knownPq = state.pqKeys[pqSlot] ?: stagedPqKeys[pqSlot]
            if (d.xwingKey.isNotEmpty()) {
                if (knownPq != null && knownPq != d.xwingKey) continue
                val valid = try {
                    XWing.parsePublicKey(E2eeId.decodeBase64(d.xwingKey))
                    true
                } catch (_: Exception) {
                    false
                }
                if (!valid) continue
                stagedPqKeys[pqSlot] = d.xwingKey
                out += TrustedTarget(botId, d.deviceId, d.curve25519, d.ed25519, d.xwingKey, isBot = true)
            } else {
                if (knownPq != null) continue
                out += TrustedTarget(botId, d.deviceId, d.curve25519, d.ed25519, xwingKey = null, isBot = true)
            }
        }
        return out
    }

    /** The fingerprint of [rec] if it is validly self-signed for [userId]; null otherwise. */
    internal fun masterFingerprint(tenantId: String, userId: String, rec: MasterKeyRecord): String? =
        parseAndVerifyMaster(tenantId, userId, rec)?.let(E2eeId::fingerprintHex)

    private fun parseAndVerifyMaster(tenantId: String, userId: String, rec: MasterKeyRecord): HybridSig.PublicKey? =
        try {
            val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(rec.masterKey))
            val sig = E2eeId.decodeBase64(rec.selfSignature)
            if (pub.verify(E2eeId.DOMAIN_MASTER, E2eeId.masterSelfMessage(tenantId, userId, pub), sig)) pub else null
        } catch (_: Exception) {
            null
        }

    internal fun verifyDeviceList(
        tenantId: String,
        userId: String,
        version: Long,
        list: SignedDeviceList,
        pub: HybridSig.PublicKey,
    ): Boolean = try {
        if (list.epoch < 1L) {
            false
        } else if (list.deviceIds.indices.any { i ->
                list.deviceIds[i].isEmpty() || (i > 0 && list.deviceIds[i - 1] >= list.deviceIds[i])
            }
        ) {
            false
        } else {
            val msg = E2eeId.deviceListMessage(tenantId, userId, version, list.epoch, list.deviceIds)
            pub.verify(E2eeId.DOMAIN_DEVICE_LIST, msg, E2eeId.decodeBase64(list.signature))
        }
    } catch (_: Exception) {
        false
    }

    private fun verifyBotDeviceList(
        tenantId: String,
        botId: String,
        list: BotDeviceListRecord,
        ownerPub: HybridSig.PublicKey,
    ): Boolean = try {
        val domain = E2eeId.botDevicesDomain(list.devices)
        val msg = E2eeId.botDevicesMessage(tenantId, list.ownerUserId, list.version, botId, list.epoch, list.devices)
        ownerPub.verify(domain, msg, E2eeId.decodeBase64(list.signature))
    } catch (_: Exception) {
        false
    }
}

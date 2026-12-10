package org.kysecurity.messages.core.keyring

data class KeyringSubkeyScope(
    val issuer: String,
    val orgId: String,
    val userId: String,
    val clientId: String,
    val keyringVersion: String,
    val keyVersion: Int,
) {
    fun aad(packageName: String): ByteArray = CanonicalTranscript.marshal(
        listOf(
            "ky-android-keyring-cache/1",
            packageName,
            issuer,
            orgId,
            userId,
            clientId,
            keyringVersion,
            keyVersion,
        ),
    )

    fun matchesAccount(issuer: String, orgId: String, userId: String, clientId: String): Boolean =
        this.issuer == issuer && this.orgId == orgId && this.userId == userId && this.clientId == clientId
}

/**
 * Thrown by [KeyringVault.saveSubkey] when the hardware Keystore key requires a fresh device
 * lock confirmation (`UserNotAuthenticatedException`) under the D1 policy.
 */
class KeyringUserAuthRequiredException(
    message: String = "Device unlock confirmation is required.",
    cause: Throwable? = null,
) : RuntimeException(message, cause)

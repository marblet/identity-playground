package net.marblet.usecase

import arrow.core.Either
import net.marblet.domain.*
import java.time.Instant
import java.util.UUID

enum class CeremonyPurpose { REGISTRATION, AUTHENTICATION }

data class CeremonyOptions(val context: String, val browserOptions: String)
data class PendingCeremony(
    val id: String,
    val browser: String,
    val purpose: CeremonyPurpose,
    val options: CeremonyOptions,
    val expiresAt: Instant,
    val userId: UUID? = null,
    val sessionId: UUID? = null,
) {
    fun matches(browser: String, purpose: CeremonyPurpose, now: Instant): Boolean =
        this.browser == browser && this.purpose == purpose && now < expiresAt
}

data class OfferedCeremony(val requestId: String, val browserOptions: String)
data class VerifiedRegistration(
    val credentialId: String, val publicKeyCose: String, val signatureCount: Long,
    val transports: Set<String>, val backupEligible: Boolean, val backedUp: Boolean,
)
data class VerifiedAssertion(val signatureCount: Long, val backupEligible: Boolean, val backedUp: Boolean)

interface CeremonyStore {
    fun put(pending: PendingCeremony): Either<IdentityError, Unit>
    // Consumption is atomic and independent of identity transaction rollback.
    fun take(id: String): Either<IdentityError, PendingCeremony?>
}

interface WebAuthn {
    fun registrationOptions(user: User, existing: List<Passkey>): Either<IdentityError, CeremonyOptions>
    fun authenticationOptions(): Either<IdentityError, CeremonyOptions>
    fun verifyRegistration(context: String, response: String, user: User, existing: List<Passkey>): Either<IdentityError, VerifiedRegistration>
    fun credentialId(response: String): Either<IdentityError, String>
    fun verifyAssertion(context: String, response: String, passkey: Passkey, user: User): Either<IdentityError, VerifiedAssertion>
}

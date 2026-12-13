package net.marblet.domain

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import java.time.Instant
import java.util.UUID

data class Passkey(
    val credentialId: String,
    val userId: UUID,
    val publicKeyCose: String,
    val signatureCount: Long,
    val transports: Set<String>,
    val backupEligible: Boolean,
    val backedUp: Boolean,
    val createdAt: Instant,
    val lastUsedAt: Instant? = null,
) {
    fun used(count: Long, eligible: Boolean, backedUp: Boolean, now: Instant): Either<IdentityError, Passkey> = either {
        ensure(eligible == backupEligible && (!backedUp || eligible) && count in 0..0xffffffffL) {
            IdentityError.InvalidPasskey
        }
        if (!backupEligible && (count > 0 || signatureCount > 0)) {
            ensure(count > signatureCount) { IdentityError.InvalidPasskey }
        }
        copy(signatureCount = maxOf(signatureCount, count), backedUp = backedUp, lastUsedAt = now)
    }
}

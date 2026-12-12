package net.marblet.domain

import java.time.Duration
import java.time.Instant
import java.util.UUID

data class DeviceSession(
    val id: UUID,
    val userId: UUID,
    val globalSessionId: UUID,
    val createdAt: Instant,
    val expiresAt: Instant,
    val revokedAt: Instant? = null,
) {
    fun isValid(user: User, now: Instant): Boolean =
        userId == user.id && globalSessionId == user.globalSessionId &&
            revokedAt == null && now >= createdAt && now < expiresAt

    fun revoke(now: Instant): DeviceSession = if (revokedAt == null) copy(revokedAt = now) else this

    companion object {
        val lifetime: Duration = Duration.ofDays(1)

        fun create(id: UUID, userId: UUID, globalSessionId: UUID, now: Instant) =
            DeviceSession(id, userId, globalSessionId, now, now.plus(lifetime))
    }
}

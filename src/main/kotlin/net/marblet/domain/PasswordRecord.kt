package net.marblet.domain

import java.time.Instant
import java.util.UUID

class PasswordRecord(val userId: UUID, val hash: String, val updatedAt: Instant) {
    override fun toString(): String = "PasswordRecord(userId=$userId, hash=[REDACTED])"
}

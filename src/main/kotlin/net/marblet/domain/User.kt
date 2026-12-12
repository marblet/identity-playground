package net.marblet.domain

import java.time.Instant
import java.util.UUID

data class User(val id: UUID, val loginId: LoginId, val globalSessionId: UUID?, val createdAt: Instant)

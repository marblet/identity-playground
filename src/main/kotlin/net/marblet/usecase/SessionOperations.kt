package net.marblet.usecase

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import net.marblet.domain.*
import java.time.Clock
import java.util.UUID

class SessionOperations(private val codec: SessionCookieCodec, private val clock: Clock, private val nextId: () -> UUID) {
    fun lookup(tx: IdentityTransaction, cookie: String?): Either<IdentityError, DeviceSession?> = either {
        if (cookie.isNullOrBlank()) return@either null
        val id = codec.decode(cookie).fold(
            { error -> if (error == IdentityError.Unauthenticated) null else raise(error) }, { it },
        )
        id?.let { tx.findSession(it) }
    }

    fun authenticated(tx: IdentityTransaction, cookie: String?): Either<IdentityError, Pair<User, DeviceSession>> = either {
        val session = lookup(tx, cookie).bind() ?: raise(IdentityError.Unauthenticated)
        val user = tx.findUser(session.userId) ?: raise(IdentityError.Unauthenticated)
        ensure(session.isValid(user, clock.instant())) { IdentityError.Unauthenticated }
        user to session
    }

    fun issue(tx: IdentityTransaction, user: User, previousCookie: String?): Either<IdentityError, IssuedSession> = either {
        val now = clock.instant()
        val global = user.globalSessionId ?: nextId()
        val authenticated = user.copy(globalSessionId = global)
        val session = DeviceSession.create(nextId(), user.id, global, now)
        val cookie = codec.encode(session.id).bind()
        lookup(tx, previousCookie).bind()?.let { tx.saveSession(it.revoke(now)) }
        tx.saveUser(authenticated)
        tx.saveSession(session)
        IssuedSession(cookie, authenticated)
    }
}

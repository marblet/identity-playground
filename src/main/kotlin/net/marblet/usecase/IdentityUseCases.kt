package net.marblet.usecase

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import net.marblet.domain.*
import java.time.Clock
import java.util.UUID

class IssuedSession(val cookieValue: String, val user: User) {
    override fun toString(): String = "IssuedSession(cookieValue=[REDACTED], userId=${user.id})"
}

class IdentityUseCases(
    private val store: IdentityStore,
    private val passwords: PasswordHasher,
    private val cookieCodec: SessionCookieCodec,
    private val clock: Clock,
    private val nextId: () -> UUID,
) {
    fun signup(loginId: String, password: String): Either<IdentityError, Unit> = either {
        val login = LoginId.parse(loginId).bind()
        val secret = Password.parse(password).bind()
        val hash = passwords.hash(secret).bind()
        store.transaction {
            val now = clock.instant()
            val user = User(nextId(), login, null, now)
            insertUser(user, PasswordRecord(user.id, hash, now))
        }.bind()
    }

    fun signin(
        loginId: String,
        password: String,
        previousCookie: String?,
    ): Either<IdentityError, IssuedSession> = either {
        val login = LoginId.parse(loginId).mapLeft { IdentityError.InvalidCredentials }.bind()
        val secret = Password.parse(password).mapLeft { IdentityError.InvalidCredentials }.bind()
        store.transaction {
            either {
                val user = findUser(login)
                val stored = user?.let { findPassword(it.id) }
                if (user == null || stored == null) {
                    passwords.dummyVerify(secret).bind()
                    raise(IdentityError.InvalidCredentials)
                }
                ensure(passwords.verify(secret, stored.hash).bind()) { IdentityError.InvalidCredentials }
                val now = clock.instant()
                val globalSessionId = user.globalSessionId ?: nextId()
                val authenticated = user.copy(globalSessionId = globalSessionId)
                val session = DeviceSession.create(
                    nextId(), user.id, globalSessionId, now,
                )
                val cookieValue = cookieCodec.encode(session.id).bind()
                // Replacing this browser's cookie also invalidates its old credential, even on account switch.
                sessionFromCookie(previousCookie).bind()?.let { saveSession(it.revoke(now)) }
                saveUser(authenticated)
                saveSession(session)
                IssuedSession(cookieValue, authenticated)
            }
        }.bind()
    }

    fun authenticate(cookieValue: String?): Either<IdentityError, User> = store.transaction {
        either { authenticated(cookieValue).bind().first }
    }

    fun signout(cookieValue: String?): Either<IdentityError, Unit> = store.transaction {
        either {
            sessionFromCookie(cookieValue).bind()?.let { saveSession(it.revoke(clock.instant())) }
        }
    }

    fun revokeAll(cookieValue: String?): Either<IdentityError, Unit> = store.transaction {
        either {
            val (user, _) = authenticated(cookieValue).bind()
            saveUser(user.copy(globalSessionId = null))
        }
    }

    // No HTTP endpoint until the password-change feature is specified.
    fun changePassword(cookieValue: String?, current: String, replacement: String): Either<IdentityError, Unit> = either {
        val currentPassword = Password.parse(current).mapLeft { IdentityError.InvalidCredentials }.bind()
        val newPassword = Password.parse(replacement).bind()
        store.transaction {
            either {
                val (user, _) = authenticated(cookieValue).bind()
                val stored = findPassword(user.id) ?: raise(IdentityError.InvalidCredentials)
                ensure(passwords.verify(currentPassword, stored.hash).bind()) { IdentityError.InvalidCredentials }
                val hash = passwords.hash(newPassword).bind()
                savePassword(PasswordRecord(user.id, hash, clock.instant()))
                saveUser(user.copy(globalSessionId = null))
            }
        }.bind()
    }

    private fun IdentityTransaction.authenticated(cookieValue: String?): Either<IdentityError, Pair<User, DeviceSession>> = either {
        val session = sessionFromCookie(cookieValue).bind() ?: raise(IdentityError.Unauthenticated)
        val user = findUser(session.userId) ?: raise(IdentityError.Unauthenticated)
        ensure(session.isValid(user, clock.instant())) { IdentityError.Unauthenticated }
        user to session
    }

    private fun IdentityTransaction.sessionFromCookie(cookieValue: String?): Either<IdentityError, DeviceSession?> = either {
        if (cookieValue.isNullOrBlank()) return@either null
        val sessionId = cookieCodec.decode(cookieValue).fold(
            { error -> if (error == IdentityError.Unauthenticated) null else raise(error) },
            { it },
        )
        sessionId?.let { findSession(it) }
    }
}

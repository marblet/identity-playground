package net.marblet.infrastructure

import arrow.core.Either
import arrow.core.left
import arrow.core.right
import net.marblet.domain.*
import net.marblet.usecase.*
import java.util.UUID

// DB stub: process-local, copy-on-write transactions. Restarting the process clears all records.
class InMemoryIdentityStore : IdentityStore {
    private data class State(
        val users: Map<UUID, User> = emptyMap(),
        val passwords: Map<UUID, PasswordRecord> = emptyMap(),
        val sessions: Map<UUID, DeviceSession> = emptyMap(),
        val passkeys: Map<String, Passkey> = emptyMap(),
    )
    private var state = State()

    @Synchronized
    override fun <A> transaction(block: IdentityTransaction.() -> Either<IdentityError, A>): Either<IdentityError, A> {
        val transaction = Transaction(state)
        return Either.catch { transaction.block() }
            .mapLeft { IdentityError.Unavailable }
            .fold({ it.left() }, { result ->
                if (result is Either.Right) state = transaction.state
                result
            })
    }

    private class Transaction(var state: State) : IdentityTransaction {
        override fun findUser(loginId: LoginId) = state.users.values.find { it.loginId == loginId }
        override fun findUser(id: UUID) = state.users[id]
        override fun findPassword(userId: UUID) = state.passwords[userId]
        override fun findSession(id: UUID) = state.sessions[id]

        override fun findPasskey(credentialId: String) = state.passkeys[credentialId]
        override fun listPasskeys(userId: UUID) = state.passkeys.values.filter { it.userId == userId }
        override fun insertPasskey(passkey: Passkey): Either<IdentityError, Unit> {
            if (findPasskey(passkey.credentialId) != null) return IdentityError.DuplicatePasskey.left()
            savePasskey(passkey)
            return Unit.right()
        }
        override fun savePasskey(passkey: Passkey) {
            state = state.copy(passkeys = state.passkeys + (passkey.credentialId to passkey))
        }

        override fun insertUser(user: User, password: PasswordRecord): Either<IdentityError, Unit> {
            if (findUser(user.loginId) != null) return IdentityError.DuplicateLoginId.left()
            state = state.copy(users = state.users + (user.id to user), passwords = state.passwords + (user.id to password))
            return Unit.right()
        }

        override fun saveUser(user: User) { state = state.copy(users = state.users + (user.id to user)) }
        override fun savePassword(password: PasswordRecord) {
            state = state.copy(passwords = state.passwords + (password.userId to password))
        }
        override fun saveSession(session: DeviceSession) {
            state = state.copy(sessions = state.sessions + (session.id to session))
        }
    }
}

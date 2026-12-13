package net.marblet.usecase

import arrow.core.Either
import net.marblet.domain.*
import java.util.UUID

interface IdentityTransaction {
    fun findUser(loginId: LoginId): User?
    fun findUser(id: UUID): User?
    fun findPassword(userId: UUID): PasswordRecord?
    fun findSession(id: UUID): DeviceSession?
    fun findPasskey(credentialId: String): Passkey?
    fun listPasskeys(userId: UUID): List<Passkey>
    fun insertPasskey(passkey: Passkey): Either<IdentityError, Unit>
    fun savePasskey(passkey: Passkey)
    fun insertUser(user: User, password: PasswordRecord): Either<IdentityError, Unit>
    fun saveUser(user: User)
    fun savePassword(password: PasswordRecord)
    fun saveSession(session: DeviceSession)
}

interface IdentityStore {
    // Commit only Right; Left and adapter failures roll back. Serialize concurrent commands.
    fun <A> transaction(block: IdentityTransaction.() -> Either<IdentityError, A>): Either<IdentityError, A>
}

interface PasswordHasher {
    fun hash(password: Password): Either<IdentityError, String>
    fun verify(password: Password, encoded: String): Either<IdentityError, Boolean>
    fun dummyVerify(password: Password): Either<IdentityError, Unit>
}

interface SecretTokens {
    fun generate(): String
}

interface SessionCookieCodec {
    fun encode(sessionId: UUID): Either<IdentityError, String>
    // Malformed, tampered, or unknown-key cookies return Unauthenticated.
    fun decode(cookieValue: String): Either<IdentityError, UUID>
}

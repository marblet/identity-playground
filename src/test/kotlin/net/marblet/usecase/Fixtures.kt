package net.marblet.usecase

import arrow.core.Either
import arrow.core.left
import arrow.core.right
import net.marblet.domain.*
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

internal class MutableClock(var now: Instant = Instant.parse("2026-12-13T00:00:00Z")) : Clock() {
    override fun instant(): Instant = now
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
}

internal class FakeTokens : SecretTokens {
    private val sequence = AtomicInteger()
    override fun generate() = "test-token-${sequence.incrementAndGet()}"
    fun hash(secret: String): String = MessageDigest.getInstance("SHA-256")
        .digest(secret.toByteArray()).joinToString("") { "%02x".format(it) }
}

internal class FakePasswords : PasswordHasher {
    var fail = false
    var hashCalls = 0
    var dummyCalls = 0
    private val tokens = FakeTokens()
    override fun hash(password: Password): Either<IdentityError, String> {
        hashCalls++
        return if (fail) IdentityError.Unavailable.left() else "fake:${tokens.hash(password.value)}".right()
    }
    override fun verify(password: Password, encoded: String): Either<IdentityError, Boolean> =
        if (fail) IdentityError.Unavailable.left() else (encoded == "fake:${tokens.hash(password.value)}").right()
    override fun dummyVerify(password: Password): Either<IdentityError, Unit> {
        dummyCalls++
        return Unit.right()
    }
}

internal class FakeStore : IdentityStore {
    var users = emptyMap<UUID, User>()
    var passwords = emptyMap<UUID, PasswordRecord>()
    var sessions = emptyMap<UUID, DeviceSession>()
    var passkeys = emptyMap<String, Passkey>()
    var failCommit = false
    var failRead = false

    @Synchronized
    override fun <A> transaction(block: IdentityTransaction.() -> Either<IdentityError, A>): Either<IdentityError, A> {
        if (failRead) return IdentityError.Unavailable.left()
        var nextUsers = users
        var nextPasswords = passwords
        var nextSessions = sessions
        var nextPasskeys = passkeys
        val tx = object : IdentityTransaction {
            override fun findUser(loginId: LoginId) = nextUsers.values.find { it.loginId == loginId }
            override fun findUser(id: UUID) = nextUsers[id]
            override fun findPassword(userId: UUID) = nextPasswords[userId]
            override fun findSession(id: UUID) = nextSessions[id]
            override fun findPasskey(credentialId: String) = nextPasskeys[credentialId]
            override fun listPasskeys(userId: UUID) = nextPasskeys.values.filter { it.userId == userId }
            override fun insertPasskey(passkey: Passkey): Either<IdentityError, Unit> {
                if (findPasskey(passkey.credentialId) != null) return IdentityError.DuplicatePasskey.left()
                savePasskey(passkey)
                return Unit.right()
            }
            override fun savePasskey(passkey: Passkey) { nextPasskeys = nextPasskeys + (passkey.credentialId to passkey) }
            override fun insertUser(user: User, password: PasswordRecord): Either<IdentityError, Unit> {
                if (findUser(user.loginId) != null) return IdentityError.DuplicateLoginId.left()
                nextUsers = nextUsers + (user.id to user)
                nextPasswords = nextPasswords + (user.id to password)
                return Unit.right()
            }
            override fun saveUser(user: User) { nextUsers = nextUsers + (user.id to user) }
            override fun savePassword(password: PasswordRecord) { nextPasswords = nextPasswords + (password.userId to password) }
            override fun saveSession(session: DeviceSession) { nextSessions = nextSessions + (session.id to session) }
        }
        val result = tx.block()
        if (failCommit) return IdentityError.Unavailable.left()
        if (result is Either.Right) {
            users = nextUsers
            passwords = nextPasswords
            sessions = nextSessions
            passkeys = nextPasskeys
        }
        return result
    }
}

internal class FakeCookieCodec : SessionCookieCodec {
    private val cookies = java.util.concurrent.ConcurrentHashMap<String, UUID>()
    private val sequence = AtomicInteger()
    var failEncode = false
    var failDecode = false

    override fun encode(sessionId: UUID): Either<IdentityError, String> {
        if (failEncode) return IdentityError.Unavailable.left()
        val cookie = "test-cookie-${sequence.incrementAndGet()}"
        cookies[cookie] = sessionId
        return cookie.right()
    }

    override fun decode(cookieValue: String): Either<IdentityError, UUID> {
        if (failDecode) return IdentityError.Unavailable.left()
        return cookies[cookieValue]?.right() ?: IdentityError.Unauthenticated.left()
    }
}

internal class Fixture {
    val store = FakeStore()
    val passwords = FakePasswords()
    val codec = FakeCookieCodec()
    val clock = MutableClock()
    val service = IdentityUseCases(store, passwords, codec, clock, UUID::randomUUID)
    fun signup(id: String = "alice123", password: String = "Secret 123!") = service.signup(id, password)
    fun signin(id: String = "alice123", password: String = "Secret 123!", previous: String? = null) =
        service.signin(id, password, previous)
    fun token(previous: String? = null): String = signin(previous = previous).success().cookieValue
}

internal fun <A : Any> Either<IdentityError, A>.success(): A = getOrNull() ?: error("Expected success")

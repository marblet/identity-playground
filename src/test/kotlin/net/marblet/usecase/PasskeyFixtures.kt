package net.marblet.usecase

import arrow.core.Either
import arrow.core.left
import arrow.core.right
import net.marblet.domain.*
import java.util.UUID

internal class FakeCeremonies : CeremonyStore {
    val pending = mutableMapOf<String, PendingCeremony>()
    var fail = false
    @Synchronized
    override fun put(pending: PendingCeremony): Either<IdentityError, Unit> {
        if (fail) return IdentityError.Unavailable.left()
        this.pending[pending.id] = pending
        return Unit.right()
    }
    @Synchronized
    override fun take(id: String): Either<IdentityError, PendingCeremony?> =
        if (fail) IdentityError.Unavailable.left() else pending.remove(id).right()
}

internal class FakeWebAuthn : WebAuthn {
    var invalid = false
    var failOptions = false
    var count = 0L
    var eligible = true
    var backedUp = true
    var excluded = emptyList<Passkey>()
    override fun registrationOptions(user: User, existing: List<Passkey>): Either<IdentityError, CeremonyOptions> {
        excluded = existing
        return options()
    }
    override fun authenticationOptions() = options()
    private fun options(): Either<IdentityError, CeremonyOptions> =
        if (failOptions) IdentityError.Unavailable.left() else CeremonyOptions("context", "{\"publicKey\":{}}").right()
    override fun credentialId(response: String): Either<IdentityError, String> = response.right()
    override fun verifyRegistration(context: String, response: String, user: User, existing: List<Passkey>): Either<IdentityError, VerifiedRegistration> =
        if (invalid) IdentityError.InvalidPasskey.left()
        else VerifiedRegistration(response, "fake-cose-key", count, setOf("internal"), eligible, backedUp).right()
    override fun verifyAssertion(context: String, response: String, passkey: Passkey, user: User): Either<IdentityError, VerifiedAssertion> =
        if (invalid) IdentityError.InvalidPasskey.left() else VerifiedAssertion(count, eligible, backedUp).right()
}

internal class PasskeyFixture {
    val identity = Fixture()
    val clock = identity.clock
    val store = identity.store
    val web = FakeWebAuthn()
    val ceremonies = FakeCeremonies()
    val service = PasskeyUseCases(store, ceremonies, web,
        SessionOperations(identity.codec, clock, UUID::randomUUID), FakeTokens(), clock)
    val browser = "browser-csrf-token"
    val cookie: String
    init { identity.signup(); cookie = identity.token() }
    fun start() = service.startRegistration(cookie, browser).success()
    fun register(id: String = "credential1") {
        service.finishRegistration(cookie, browser, start().requestId, id).success()
    }
    fun signin(id: String = "credential1", previous: String? = null): Either<IdentityError, IssuedSession> {
        val request = service.startAuthentication(browser).success()
        return service.finishAuthentication(previous, browser, request.requestId, id)
    }
}

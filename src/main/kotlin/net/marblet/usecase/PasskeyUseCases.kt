package net.marblet.usecase

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import net.marblet.domain.*
import java.time.Clock

class PasskeyUseCases(
    private val store: IdentityStore,
    private val ceremonies: CeremonyStore,
    private val webAuthn: WebAuthn,
    private val sessions: SessionOperations,
    private val tokens: SecretTokens,
    private val clock: Clock,
) {
    fun list(cookie: String?): Either<IdentityError, List<Passkey>> = store.transaction {
        either {
            val (user, _) = sessions.authenticated(this@transaction, cookie).bind()
            listPasskeys(user.id).sortedByDescending { it.createdAt }
        }
    }

    fun startRegistration(cookie: String?, browser: String): Either<IdentityError, OfferedCeremony> = either {
        val pending = store.transaction {
            either {
                val (user, session) = sessions.authenticated(this@transaction, cookie).bind()
                val options = webAuthn.registrationOptions(user, listPasskeys(user.id)).bind()
                PendingCeremony(tokens.generate(), browser, CeremonyPurpose.REGISTRATION, options,
                    clock.instant().plusSeconds(300), user.id, session.id)
            }
        }.bind()
        ceremonies.put(pending).bind()
        OfferedCeremony(pending.id, pending.options.browserOptions)
    }

    fun finishRegistration(cookie: String?, browser: String, requestId: String, response: String): Either<IdentityError, Unit> = store.transaction {
        either {
            val (user, session) = sessions.authenticated(this@transaction, cookie).bind()
            val pending = consume(requestId, browser, CeremonyPurpose.REGISTRATION).bind()
            ensure(pending.userId == user.id && pending.sessionId == session.id) { IdentityError.InvalidPasskey }
            val verified = webAuthn.verifyRegistration(pending.options.context, response, user, listPasskeys(user.id)).bind()
            ensure(!verified.backedUp || verified.backupEligible) { IdentityError.InvalidPasskey }
            insertPasskey(Passkey(verified.credentialId, user.id, verified.publicKeyCose,
                verified.signatureCount, verified.transports, verified.backupEligible, verified.backedUp, clock.instant())).bind()
        }
    }

    fun startAuthentication(browser: String): Either<IdentityError, OfferedCeremony> = either {
        val options = webAuthn.authenticationOptions().bind()
        val pending = PendingCeremony(tokens.generate(), browser, CeremonyPurpose.AUTHENTICATION, options, clock.instant().plusSeconds(300))
        ceremonies.put(pending).bind()
        OfferedCeremony(pending.id, options.browserOptions)
    }

    fun finishAuthentication(previousCookie: String?, browser: String, requestId: String, response: String): Either<IdentityError, IssuedSession> = either {
        val pending = consume(requestId, browser, CeremonyPurpose.AUTHENTICATION).bind()
        store.transaction {
            either {
                val id = webAuthn.credentialId(response).bind()
                val passkey = findPasskey(id) ?: raise(IdentityError.InvalidPasskey)
                val user = findUser(passkey.userId) ?: raise(IdentityError.InvalidPasskey)
                val verified = webAuthn.verifyAssertion(pending.options.context, response, passkey, user).bind()
                val updated = passkey.used(verified.signatureCount, verified.backupEligible, verified.backedUp, clock.instant()).bind()
                val issued = sessions.issue(this@transaction, user, previousCookie).bind()
                savePasskey(updated)
                issued
            }
        }.bind()
    }

    private fun consume(id: String, browser: String, purpose: CeremonyPurpose): Either<IdentityError, PendingCeremony> = either {
        val pending = ceremonies.take(id).bind() ?: raise(IdentityError.InvalidPasskey)
        ensure(pending.matches(browser, purpose, clock.instant())) { IdentityError.InvalidPasskey }
        pending
    }
}

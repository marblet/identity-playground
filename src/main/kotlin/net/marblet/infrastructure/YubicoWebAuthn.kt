package net.marblet.infrastructure

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import com.yubico.webauthn.*
import com.yubico.webauthn.data.*
import com.yubico.webauthn.data.ByteArray
import net.marblet.domain.IdentityError
import net.marblet.domain.Passkey
import net.marblet.domain.User
import net.marblet.usecase.*
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.util.Optional

class YubicoWebAuthn(private val rpId: String, private val origin: String) : WebAuthn {
    private fun handle(user: User) = ByteArray(ByteBuffer.allocate(16)
        .putLong(user.id.mostSignificantBits).putLong(user.id.leastSignificantBits).array())

    private fun descriptor(passkey: Passkey) = PublicKeyCredentialDescriptor.builder()
        .id(ByteArray.fromBase64Url(passkey.credentialId))
        .transports(passkey.transports.map { AuthenticatorTransport.of(it) }.toSet()).build()

    private fun registered(passkey: Passkey, user: User) = RegisteredCredential.builder()
        .credentialId(ByteArray.fromBase64Url(passkey.credentialId)).userHandle(handle(user))
        .publicKeyCose(ByteArray.fromBase64Url(passkey.publicKeyCose)).signatureCount(passkey.signatureCount)
        .build()

    private fun rp(user: User? = null, passkeys: List<Passkey> = emptyList()): RelyingParty {
        val repository = object : CredentialRepository {
            override fun getCredentialIdsForUsername(username: String): Set<PublicKeyCredentialDescriptor> =
                if (user?.loginId?.value == username) passkeys.map(::descriptor).toSet() else emptySet()
            override fun getUserHandleForUsername(username: String): Optional<ByteArray> =
                Optional.ofNullable(user?.takeIf { it.loginId.value == username }?.let(::handle))
            override fun getUsernameForUserHandle(userHandle: ByteArray): Optional<String> =
                Optional.ofNullable(user?.takeIf { handle(it) == userHandle }?.loginId?.value)
            override fun lookup(id: ByteArray, userHandle: ByteArray): Optional<RegisteredCredential> =
                Optional.ofNullable(user?.takeIf { handle(it) == userHandle }?.let { owner ->
                    passkeys.find { it.credentialId == id.base64Url && it.userId == owner.id }?.let { registered(it, owner) }
                })
            override fun lookupAll(id: ByteArray): Set<RegisteredCredential> =
                user?.let { owner -> passkeys.filter { it.credentialId == id.base64Url && it.userId == owner.id }
                    .map { registered(it, owner) }.toSet() } ?: emptySet()
        }
        return RelyingParty.builder()
            .identity(RelyingPartyIdentity.builder().id(rpId).name("Identity Playground").build())
            .credentialRepository(repository).origins(setOf(origin))
            .preferredPubkeyParams(listOf(PublicKeyCredentialParameters.ES256))
            .attestationConveyancePreference(AttestationConveyancePreference.NONE)
            .allowOriginPort(false).allowOriginSubdomain(false).validateSignatureCounter(false).build()
    }

    override fun registrationOptions(user: User, existing: List<Passkey>): Either<IdentityError, CeremonyOptions> =
        Either.catch {
            val request = rp(user, existing).startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder().name(user.loginId.value).displayName(user.loginId.value).id(handle(user)).build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder().residentKey(ResidentKeyRequirement.REQUIRED)
                    .userVerification(UserVerificationRequirement.REQUIRED).build())
                .timeout(300000).build())
            CeremonyOptions(request.toJson(), request.toCredentialsCreateJson())
        }.mapLeft { IdentityError.Unavailable }

    override fun authenticationOptions(): Either<IdentityError, CeremonyOptions> = Either.catch {
        val request = rp().startAssertion(StartAssertionOptions.builder()
            .userVerification(UserVerificationRequirement.REQUIRED).timeout(300000).build())
        CeremonyOptions(request.toJson(), request.toCredentialsGetJson())
    }.mapLeft { IdentityError.Unavailable }

    // Yubico 2.x marks WebAuthn backup flags experimental; they are needed for synced passkeys.
    @Suppress("DEPRECATION")
    override fun verifyRegistration(context: String, response: String, user: User, existing: List<Passkey>): Either<IdentityError, VerifiedRegistration> = either {
        val credential = verify { PublicKeyCredential.parseRegistrationResponseJson(response) }.bind()
        val result = verify {
            rp(user, existing).finishRegistration(FinishRegistrationOptions.builder()
                .request(PublicKeyCredentialCreationOptions.fromJson(context))
                .response(credential).build())
        }.bind()
        val publicKey = verify { result.parsedPublicKey }.bind() as? ECPublicKey ?: raise(IdentityError.InvalidPasskey)
        val p256 = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        ensure(publicKey.params.curve == p256.curve && publicKey.params.order == p256.order &&
            publicKey.params.generator == p256.generator && result.isUserVerified() && result.isDiscoverable.orElse(true)) { IdentityError.InvalidPasskey }
        val flags = credential.response.parsedAuthenticatorData.flags
        VerifiedRegistration(result.keyId.id.base64Url, result.publicKeyCose.base64Url, result.signatureCount,
            result.keyId.transports.map { transports -> transports.map { it.id }.toSet() }.orElse(emptySet()), flags.BE, flags.BS)
    }

    override fun credentialId(response: String): Either<IdentityError, String> =
        verify { PublicKeyCredential.parseAssertionResponseJson(response).id.base64Url }

    @Suppress("DEPRECATION")
    override fun verifyAssertion(context: String, response: String, passkey: Passkey, user: User): Either<IdentityError, VerifiedAssertion> = either {
        val credential = verify { PublicKeyCredential.parseAssertionResponseJson(response) }.bind()
        ensure(credential.response.userHandle.orElse(null) == handle(user)) { IdentityError.InvalidPasskey }
        val result = verify {
            rp(user, listOf(passkey)).finishAssertion(FinishAssertionOptions.builder()
                .request(AssertionRequest.fromJson(context)).response(credential).build())
        }.bind()
        ensure(result.isSuccess && result.isUserVerified() && credential.id.base64Url == passkey.credentialId) { IdentityError.InvalidPasskey }
        val flags = credential.response.parsedAuthenticatorData.flags
        VerifiedAssertion(result.signatureCount, flags.BE, flags.BS)
    }

    private fun <A> verify(block: () -> A): Either<IdentityError, A> = Either.catch(block).mapLeft { IdentityError.InvalidPasskey }
}

package net.marblet.infrastructure

import arrow.core.Either
import com.fasterxml.jackson.databind.json.JsonMapper
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import net.marblet.domain.*
import net.marblet.usecase.CeremonyOptions
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.UUID

private class TestAuthenticator {
    val mapper = JsonMapper.builder().build()
    val user = User(UUID.randomUUID(), LoginId.parse("alice123").getOrNull()!!, null, Instant.EPOCH)
    val engine = YubicoWebAuthn("localhost", "http://localhost:8080")
    val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val id = ByteArray(32) { (it + 1).toByte() }
    fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun hash(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun coordinate(value: BigInteger) = value.toByteArray().takeLast(32).toByteArray().let { ByteArray(32 - it.size) + it }
    private fun bytes(value: ByteArray): ByteArray =
        (if (value.size < 256) byteArrayOf(0x58, value.size.toByte()) else byteArrayOf(0x59, (value.size shr 8).toByte(), value.size.toByte())) + value
    private fun challenge(options: CeremonyOptions) = mapper.readTree(options.browserOptions).path("publicKey").path("challenge").asText()
    private fun client(options: CeremonyOptions, type: String, origin: String, wrongChallenge: Boolean) = mapper.createObjectNode()
        .put("type", type).put("origin", origin).put("challenge", if (wrongChallenge) "wrong" else challenge(options))
        .put("crossOrigin", false).toString().toByteArray()
    private fun authData(flags: Int, rp: String) = hash(rp.toByteArray()) + byteArrayOf(flags.toByte()) + ByteArray(4)

    fun registration(options: CeremonyOptions, origin: String = "http://localhost:8080", flags: Int = 0x5d,
        rp: String = "localhost", wrongChallenge: Boolean = false, alg: Int = -7): String {
        val public = keys.public as ECPublicKey
        val cose = hex("a5010203") + (if (alg == -7) hex("26") else hex("390100")) +
            hex("2001215820") + coordinate(public.w.affineX) + hex("225820") + coordinate(public.w.affineY)
        val data = authData(flags, rp) + ByteArray(16) + byteArrayOf(0, id.size.toByte()) + id + cose
        val attestation = hex("a363666d74646e6f6e65686175746844617461") + bytes(data) + hex("6761747453746d74a0")
        val root = mapper.createObjectNode().put("id", b64(id)).put("type", "public-key")
        root.putObject("response").put("clientDataJSON", b64(client(options, "webauthn.create", origin, wrongChallenge)))
            .put("attestationObject", b64(attestation)).putArray("transports").add("internal")
        root.putObject("clientExtensionResults").putObject("credProps").put("rk", true)
        return root.toString()
    }
    fun register(): Passkey {
        val offered = engine.registrationOptions(user, emptyList()).getOrNull()!!
        val result = engine.verifyRegistration(offered.context, registration(offered), user, emptyList()).getOrNull()!!
        return Passkey(result.credentialId, user.id, result.publicKeyCose, result.signatureCount,
            result.transports, result.backupEligible, result.backedUp, Instant.EPOCH)
    }
    fun assertion(options: CeremonyOptions, origin: String = "http://localhost:8080", flags: Int = 0x1d,
        rp: String = "localhost", wrongChallenge: Boolean = false, wrongHandle: Boolean = false, badSignature: Boolean = false): String {
        val client = client(options, "webauthn.get", origin, wrongChallenge)
        val data = authData(flags, rp)
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(keys.private); update(data + hash(client)) }.sign()
        if (badSignature) signature[signature.lastIndex] = (signature.last().toInt() xor 1).toByte()
        val userId = if (wrongHandle) UUID.randomUUID() else user.id
        val handle = ByteBuffer.allocate(16).putLong(userId.mostSignificantBits).putLong(userId.leastSignificantBits).array()
        val root = mapper.createObjectNode().put("id", b64(id)).put("type", "public-key")
        root.putObject("response").put("clientDataJSON", b64(client)).put("authenticatorData", b64(data))
            .put("signature", b64(signature)).put("userHandle", b64(handle))
        root.putObject("clientExtensionResults")
        return root.toString()
    }
}

class YubicoWebAuthnTest : StringSpec({
    "ES256のみ・discoverable必須・ユーザ検証必須・attestationなしを指定する" {
        val a = TestAuthenticator()
        val offered = a.engine.registrationOptions(a.user, emptyList()).getOrNull()!!
        val node = a.mapper.readTree(offered.browserOptions).path("publicKey")
        node.path("pubKeyCredParams").map { it.path("alg").asInt() } shouldBe listOf(-7)
        node.path("authenticatorSelection").path("residentKey").asText() shouldBe "required"
        node.path("authenticatorSelection").path("userVerification").asText() shouldBe "required"
        node.path("attestation").asText() shouldBe "none"
        Base64.getUrlDecoder().decode(node.path("user").path("id").asText()).size shouldBe 16
        Base64.getUrlDecoder().decode(node.path("challenge").asText()).size shouldBe 32
    }
    "実際のP-256鍵の登録と署名認証が成功する" {
        val a = TestAuthenticator()
        val passkey = a.register()
        val offered = a.engine.authenticationOptions().getOrNull()!!
        a.engine.verifyAssertion(offered.context, a.assertion(offered), passkey, a.user).isRight() shouldBe true
        passkey.backupEligible shouldBe true
        passkey.backedUp shouldBe true
    }
    "登録済みの鍵をexcludeCredentialsに含める" {
        val a = TestAuthenticator()
        val passkey = a.register()
        val offered = a.engine.registrationOptions(a.user, listOf(passkey)).getOrNull()!!
        a.mapper.readTree(offered.browserOptions).path("publicKey").path("excludeCredentials")
            .map { it.path("id").asText() } shouldBe listOf(passkey.credentialId)
    }
    listOf("origin", "rp", "challenge", "UP", "UV", "algorithm").forEach { invalid ->
        "登録結果の${invalid}が不正なら拒否する" {
            val a = TestAuthenticator()
            val offered = a.engine.registrationOptions(a.user, emptyList()).getOrNull()!!
            val response = a.registration(offered,
                origin = if (invalid == "origin") "http://attacker.invalid" else "http://localhost:8080",
                rp = if (invalid == "rp") "attacker.invalid" else "localhost",
                wrongChallenge = invalid == "challenge", flags = when (invalid) { "UP" -> 0x5c; "UV" -> 0x59; else -> 0x5d },
                alg = if (invalid == "algorithm") -257 else -7)
            a.engine.verifyRegistration(offered.context, response, a.user, emptyList()) shouldBe Either.Left(IdentityError.InvalidPasskey)
        }
    }
    listOf("origin", "rp", "challenge", "UP", "UV", "userHandle", "signature").forEach { invalid ->
        "認証結果の${invalid}が不正なら拒否する" {
            val a = TestAuthenticator()
            val passkey = a.register()
            val offered = a.engine.authenticationOptions().getOrNull()!!
            val response = a.assertion(offered,
                origin = if (invalid == "origin") "http://attacker.invalid" else "http://localhost:8080",
                rp = if (invalid == "rp") "attacker.invalid" else "localhost",
                wrongChallenge = invalid == "challenge", wrongHandle = invalid == "userHandle", badSignature = invalid == "signature",
                flags = when (invalid) { "UP" -> 0x1c; "UV" -> 0x19; else -> 0x1d })
            a.engine.verifyAssertion(offered.context, response, passkey, a.user) shouldBe Either.Left(IdentityError.InvalidPasskey)
        }
    }
})

package net.marblet.infrastructure

import arrow.core.Either
import arrow.core.flatMap
import arrow.core.left
import arrow.core.right
import net.marblet.domain.IdentityError
import net.marblet.usecase.SessionCookieCodec
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class Aes256GcmSessionCookieCodec private constructor(private val key: SecretKeySpec) : SessionCookieCodec {
    private val random = SecureRandom()

    override fun encode(sessionId: UUID): Either<IdentityError, String> = Either.catch {
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        val plaintext = ByteBuffer.allocate(16)
            .putLong(sessionId.mostSignificantBits).putLong(sessionId.leastSignificantBits).array()
        val cipher = cipher(Cipher.ENCRYPT_MODE, nonce)
        val ciphertext = cipher.doFinal(plaintext)
        Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(VERSION) + nonce + ciphertext)
    }.mapLeft { IdentityError.Unavailable }

    override fun decode(cookieValue: String): Either<IdentityError, UUID> {
        if (!COOKIE_PATTERN.matches(cookieValue)) return IdentityError.Unauthenticated.left()
        return Either.catch {
            val payload = Base64.getUrlDecoder().decode(cookieValue)
            if (payload.size != PAYLOAD_BYTES || payload[0] != VERSION) return IdentityError.Unauthenticated.left()
            val nonce = payload.copyOfRange(1, 1 + NONCE_BYTES)
            val ciphertext = payload.copyOfRange(1 + NONCE_BYTES, payload.size)
            val plaintext = ByteBuffer.wrap(cipher(Cipher.DECRYPT_MODE, nonce).doFinal(ciphertext))
            UUID(plaintext.long, plaintext.long)
        }.mapLeft {
            when (it) {
                is AEADBadTagException, is IllegalArgumentException -> IdentityError.Unauthenticated
                else -> IdentityError.Unavailable
            }
        }
    }

    private fun cipher(mode: Int, nonce: ByteArray): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(mode, key, GCMParameterSpec(TAG_BITS, nonce))
        updateAAD(ASSOCIATED_DATA)
    }

    companion object {
        private const val VERSION: Byte = 1
        private const val NONCE_BYTES = 12
        private const val TAG_BITS = 128
        private const val PAYLOAD_BYTES = 1 + NONCE_BYTES + 16 + TAG_BITS / 8
        private val COOKIE_PATTERN = Regex("[A-Za-z0-9_-]{60}")
        private val ASSOCIATED_DATA = "__Host-identity_session:v1".toByteArray(Charsets.US_ASCII)
        private const val KEY_ERROR = "IDENTITY_SESSION_KEY must be a Base64-encoded 32-byte key"

        // A process-local key keeps the sample runnable; configure a shared key for persistent deployments.
        fun create(base64Key: String? = null): Either<String, Aes256GcmSessionCookieCodec> =
            Either.catch {
                if (base64Key == null) ByteArray(32).also(SecureRandom()::nextBytes)
                else Base64.getDecoder().decode(base64Key)
            }.mapLeft { KEY_ERROR }.flatMap { bytes ->
                if (bytes.size != 32) KEY_ERROR.left()
                else Aes256GcmSessionCookieCodec(SecretKeySpec(bytes, "AES")).right()
                    .also { bytes.fill(0) }
            }
    }
}

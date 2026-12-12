package net.marblet.infrastructure

import arrow.core.Either
import net.marblet.domain.IdentityError
import net.marblet.domain.Password
import net.marblet.usecase.PasswordHasher
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

class Argon2idPasswordHasher : PasswordHasher {
    private val random = SecureRandom()
    private val encoder = Base64.getEncoder().withoutPadding()
    private val decoder = Base64.getDecoder()
    private val dummyHash by lazy { encode("dummy-password-for-timing") }

    override fun hash(password: Password): Either<IdentityError, String> = boundary { encode(password.value) }

    override fun verify(password: Password, encoded: String): Either<IdentityError, Boolean> = boundary {
        val parts = encoded.split('$')
        if (parts.size != 6 || parts[1] != "argon2id" || parts[2] != "v=19") return@boundary false
        val parameters = Regex("m=([0-9]+),t=([0-9]+),p=([0-9]+)").matchEntire(parts[3]) ?: return@boundary false
        val (memory, iterations, parallelism) = parameters.destructured
        val m = memory.toIntOrNull() ?: return@boundary false
        val t = iterations.toIntOrNull() ?: return@boundary false
        val p = parallelism.toIntOrNull() ?: return@boundary false
        // Reject corrupt/unbounded stored parameters before allocating memory.
        if (m !in 19456..262144 || t !in 2..10 || p !in 1..4) return@boundary false
        val salt = decoder.decode(parts[4])
        val expected = decoder.decode(parts[5])
        if (salt.size != 16 || expected.size != 32) return@boundary false
        MessageDigest.isEqual(expected, derive(password.value, salt, m, t, p))
    }

    override fun dummyVerify(password: Password): Either<IdentityError, Unit> = boundary {
        val parts = dummyHash.split('$')
        derive(password.value, decoder.decode(parts[4]), 19456, 2, 1)
    }.map { }

    private fun encode(password: String): String {
        val salt = ByteArray(16).also(random::nextBytes)
        val digest = derive(password, salt, 19456, 2, 1)
        return "\$argon2id\$v=19\$m=19456,t=2,p=1\$${encoder.encodeToString(salt)}\$${encoder.encodeToString(digest)}"
    }

    private fun derive(password: String, salt: ByteArray, memory: Int, iterations: Int, parallelism: Int): ByteArray {
        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(memory).withIterations(iterations).withParallelism(parallelism).withSalt(salt).build()
        val generator = Argon2BytesGenerator().also { it.init(parameters) }
        val input = password.toByteArray(Charsets.UTF_8)
        return try { ByteArray(32).also { generator.generateBytes(input, it) } }
        finally { input.fill(0); parameters.clear() }
    }

    private fun <A> boundary(block: () -> A): Either<IdentityError, A> =
        Either.catch(block).mapLeft { IdentityError.Unavailable }
}

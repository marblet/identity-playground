package net.marblet.infrastructure

import net.marblet.usecase.SecretTokens
import java.security.SecureRandom
import java.util.Base64

class SecureTokens : SecretTokens {
    private val random = SecureRandom()
    override fun generate(): String = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(ByteArray(32).also(random::nextBytes))
}

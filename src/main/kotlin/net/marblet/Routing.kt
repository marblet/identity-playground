package net.marblet

import arrow.core.getOrElse
import io.ktor.http.HttpHeaders
import io.ktor.server.application.*
import io.ktor.server.plugins.defaultheaders.*
import io.ktor.server.routing.*
import net.marblet.controller.IdentityController
import net.marblet.infrastructure.*
import net.marblet.usecase.IdentityUseCases
import java.time.Clock
import java.util.UUID

fun Application.configureRouting() {
    install(DefaultHeaders) {
        header(HttpHeaders.CacheControl, "no-store")
        header("X-Content-Type-Options", "nosniff")
        header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        header("Referrer-Policy", "no-referrer")
    }
    val tokens = SecureTokens()
    val cookieCodec = Aes256GcmSessionCookieCodec.create(System.getenv("IDENTITY_SESSION_KEY"))
        .getOrElse { error(it) }
    val identities = IdentityUseCases(
        InMemoryIdentityStore(), Argon2idPasswordHasher(), cookieCodec,
        Clock.systemUTC(), UUID::randomUUID,
    )
    val controller = IdentityController(identities, tokens)
    routing { with(controller) { routes() } }
}

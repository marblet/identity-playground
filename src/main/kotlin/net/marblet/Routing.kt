package net.marblet

import arrow.core.getOrElse
import io.ktor.http.HttpHeaders
import io.ktor.server.application.*
import io.ktor.server.plugins.defaultheaders.*
import io.ktor.server.routing.*
import net.marblet.controller.IdentityController
import net.marblet.controller.BrowserSecurity
import net.marblet.controller.PasskeyController
import net.marblet.infrastructure.*
import net.marblet.usecase.IdentityUseCases
import net.marblet.usecase.SessionOperations
import net.marblet.usecase.PasskeyUseCases
import java.time.Clock
import java.util.UUID

fun Application.configureRouting() {
    install(DefaultHeaders) {
        header(HttpHeaders.CacheControl, "no-store")
        header("X-Content-Type-Options", "nosniff")
        header("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        header("Referrer-Policy", "no-referrer")
    }
    val tokens = SecureTokens()
    val cookieCodec = Aes256GcmSessionCookieCodec.create(System.getenv("IDENTITY_SESSION_KEY"))
        .getOrElse { error(it) }
    val store = InMemoryIdentityStore()
    val clock = Clock.systemUTC()
    val security = BrowserSecurity(tokens)
    val identities = IdentityUseCases(
        store, Argon2idPasswordHasher(), cookieCodec,
        clock, UUID::randomUUID,
    )
    val controller = IdentityController(identities, security)
    val passkeys = PasskeyUseCases(store, InMemoryCeremonyStore(clock),
        YubicoWebAuthn(System.getenv("WEBAUTHN_RP_ID") ?: "localhost", System.getenv("WEBAUTHN_ORIGIN") ?: "http://localhost:8080"),
        SessionOperations(cookieCodec, clock, UUID::randomUUID), tokens, clock)
    val passkeyController = PasskeyController(identities, passkeys, security)
    routing {
        with(controller) { routes() }
        with(passkeyController) { routes() }
    }
}

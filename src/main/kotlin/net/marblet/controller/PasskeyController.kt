package net.marblet.controller

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.node.ObjectNode
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.html.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.html.*
import net.marblet.domain.IdentityError
import net.marblet.usecase.*
import java.time.ZoneId
import java.time.format.DateTimeFormatter

class PasskeyController(
    private val identities: IdentityUseCases,
    private val passkeys: PasskeyUseCases,
    private val security: BrowserSecurity,
) {
    private val displayTime = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss").withZone(ZoneId.of("Asia/Tokyo"))

    fun Route.routes() {
        get("/assets/passkeys.js") {
            val script = PasskeyController::class.java.getResource("/static/passkeys.js")?.readText()
            if (script == null) call.respond(HttpStatusCode.NotFound)
            else call.respondText(script, ContentType.Application.JavaScript)
        }
        get("/signin/passkeys") { ceremonyPage(false) }
        get("/passkeys/register") {
            identities.authenticate(security.sessionCookie(call)).fold(
                { pageError(it) }, { ceremonyPage(true) },
            )
        }
        get("/passkeys") {
            passkeys.list(security.sessionCookie(call)).fold(
                { pageError(it) },
                { records -> call.respondHtml {
                    identityPage("登録済みパスキー") {
                        if (records.isEmpty()) p { +"パスキーは未登録です" }
                        else table {
                            caption { +"日時は日本時間" }
                            thead { tr { th { +"登録日時" }; th { +"最終利用日時" } } }
                            tbody { records.forEach { passkey -> tr {
                                td { time { attributes["datetime"] = passkey.createdAt.toString(); +displayTime.format(passkey.createdAt) } }
                                td { +(passkey.lastUsedAt?.let(displayTime::format) ?: "未使用") }
                            } } }
                        }
                        a(href = "/passkeys/register") { +"パスキーを登録" }
                        br {}
                        a(href = "/") { +"アカウントへ" }
                    }
                } },
            )
        }
        post("/passkeys/register/options") {
            security.checkedJson(call) ?: return@post
            passkeys.startRegistration(security.sessionCookie(call), security.csrfToken(call)).fold(
                { apiError(it) }, { options(it) },
            )
        }
        post("/passkeys/register/verify") {
            val input = security.checkedJson(call) ?: return@post
            val requestId = input.path("requestId").takeIf { it.isTextual }?.asText().orEmpty()
            passkeys.finishRegistration(security.sessionCookie(call), security.csrfToken(call), requestId,
                input.path("credential").toString()).fold(
                { apiError(it) }, { json(HttpJson.mapper.createObjectNode().put("redirectTo", "/passkeys")) },
            )
        }
        post("/signin/passkeys/options") {
            security.checkedJson(call) ?: return@post
            passkeys.startAuthentication(security.csrfToken(call)).fold(
                { apiError(it) }, { options(it, authentication = true) },
            )
        }
        post("/signin/passkeys/verify") {
            val input = security.checkedJson(call) ?: return@post
            val requestId = input.path("requestId").takeIf { it.isTextual }?.asText().orEmpty()
            passkeys.finishAuthentication(security.sessionCookie(call), security.csrfToken(call), requestId,
                input.path("credential").toString()).fold(
                { apiError(it) }, { issued ->
                    security.setSessionCookie(call, issued.cookieValue)
                    json(HttpJson.mapper.createObjectNode().put("redirectTo", "/"))
                },
            )
        }
    }

    private suspend fun RoutingContext.ceremonyPage(registration: Boolean) {
        val csrf = security.csrfToken(call)
        call.respondHtml {
            identityPage(if (registration) "パスキー登録" else "パスキーでログイン",
                passkeyMode = if (registration) "register" else "signin") {
                csrfField(csrf)
                p { attributes["role"] = "alert"; id = "passkey-message" }
                button { id = "passkey-action"; +(if (registration) "パスキーを登録" else "パスキーでログイン") }
                br {}
                a(href = if (registration) "/passkeys" else "/signin") {
                    +(if (registration) "一覧に戻る" else "パスワードでログイン")
                }
                script(src = "/assets/passkeys.js") { defer = true }
            }
        }
    }

    private suspend fun RoutingContext.options(offered: OfferedCeremony, authentication: Boolean = false) {
        val node = HttpJson.mapper.readTree(offered.browserOptions) as ObjectNode
        if (authentication) {
            val publicKey = node.path("publicKey") as ObjectNode
            if (!publicKey.has("allowCredentials")) publicKey.putArray("allowCredentials")
        }
        node.put("requestId", offered.requestId)
        json(node)
    }

    private suspend fun RoutingContext.pageError(error: IdentityError) {
        if (error == IdentityError.Unauthenticated) {
            call.response.headers.append(HttpHeaders.Location, "/signin")
            call.respond(HttpStatusCode.SeeOther)
        } else apiError(error)
    }
    private suspend fun RoutingContext.apiError(error: IdentityError) {
        val status = when (error) {
            IdentityError.Unauthenticated -> HttpStatusCode.Unauthorized
            IdentityError.Unavailable -> HttpStatusCode.ServiceUnavailable
            IdentityError.DuplicatePasskey -> HttpStatusCode.Conflict
            else -> HttpStatusCode.BadRequest
        }
        val message = when (error) {
            IdentityError.Unauthenticated -> "ログインし直してください"
            IdentityError.Unavailable -> "処理に失敗しました。時間をおいてやり直してください"
            IdentityError.DuplicatePasskey -> "このパスキーは登録済みです"
            else -> "パスキーを確認できませんでした。もう一度やり直してください"
        }
        json(HttpJson.mapper.createObjectNode().put("error", message), status)
    }
    private suspend fun RoutingContext.json(node: JsonNode, status: HttpStatusCode = HttpStatusCode.OK) {
        call.respondText(node.toString(), ContentType.Application.Json, status)
    }
}

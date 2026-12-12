package net.marblet.controller

import arrow.core.Either
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.html.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import net.marblet.domain.IdentityError
import net.marblet.usecase.IdentityUseCases
import net.marblet.usecase.SecretTokens
import kotlinx.html.*
import java.security.MessageDigest

private const val SESSION_COOKIE = "__Host-identity_session"
private const val CSRF_COOKIE = "__Host-identity_csrf"
private const val COOKIE_LIFETIME = 604800
private val tokenPattern = Regex("[A-Za-z0-9_-]{43}")

class IdentityController(private val identities: IdentityUseCases, private val tokens: SecretTokens) {
    fun Route.routes() {
        get("/signup") { renderForm(signup = true) }
        get("/signin") { renderForm(signup = false) }

        post("/signup") {
            val form = checkedForm() ?: return@post
            identities.signup(form["id"].orEmpty(), form["password"].orEmpty()).fold(
                { renderForm(true, it, form["id"].orEmpty()) },
                { redirect("/signin") },
            )
        }
        post("/signin/password") {
            val form = checkedForm() ?: return@post
            identities.signin(
                form["id"].orEmpty(), form["password"].orEmpty(),
                sessionCookie(),
            ).fold(
                { renderForm(false, it, form["id"].orEmpty()) },
                { issued ->
                    setCookie(SESSION_COOKIE, issued.cookieValue, COOKIE_LIFETIME)
                    redirect("/")
                },
            )
        }
        get("/") {
            identities.authenticate(sessionCookie()).fold(
                { error ->
                    if (error == IdentityError.Unauthenticated) redirect("/signin")
                    else unavailable()
                },
                { user ->
                    val csrf = csrfToken()
                    call.respondHtml {
                        identityPage("アカウント") {
                            p { +"${user.loginId.value} としてログイン中" }
                            form(action = "/signout", method = FormMethod.post) {
                                csrfField(csrf)
                                button { +"ログアウト" }
                            }
                            form(action = "/sessions/revoke", method = FormMethod.post) {
                                csrfField(csrf)
                                button { +"全端末のセッションを失効" }
                            }
                        }
                    }
                },
            )
        }
        post("/signout") {
            checkedForm() ?: return@post
            identities.signout(sessionCookie()).fold(
                { unavailable() },
                { clearSessionCookie(); redirect("/signin") },
            )
        }
        post("/sessions/revoke") {
            checkedForm() ?: return@post
            identities.revokeAll(sessionCookie()).fold(
                { error ->
                    if (error == IdentityError.Unauthenticated) {
                        clearSessionCookie()
                        redirect("/signin")
                    } else unavailable()
                },
                { clearSessionCookie(); redirect("/signin") },
            )
        }
    }

    private suspend fun RoutingContext.checkedForm(): Parameters? {
        if (call.request.contentType().withoutParameters() != ContentType.Application.FormUrlEncoded) {
            call.respond(HttpStatusCode.UnsupportedMediaType)
            return null
        }
        val parsed = Either.catch { call.receiveParameters() }
        val form = parsed.getOrNull()
        if (form == null || form.names().any { form.getAll(it)?.size != 1 }) {
            call.respondText("入力が不正です", status = HttpStatusCode.BadRequest)
            return null
        }
        val cookie = call.request.cookies[CSRF_COOKIE]
        val submitted = form["csrf"]
        if (cookie == null || submitted == null || !tokenPattern.matches(cookie) ||
            !tokenPattern.matches(submitted) ||
            !MessageDigest.isEqual(cookie.toByteArray(), submitted.toByteArray())
        ) {
            call.respondText("画面を再読み込みしてやり直してください", status = HttpStatusCode.Forbidden)
            return null
        }
        return form
    }

    private suspend fun RoutingContext.renderForm(
        signup: Boolean,
        error: IdentityError? = null,
        loginId: String = "",
    ) {
        val title = if (signup) "Signup" else "Signin"
        val action = if (signup) "/signup" else "/signin/password"
        val message = when (error) {
            null -> ""
            IdentityError.InvalidLoginId -> "IDは小文字英数字8〜32文字で入力してください"
            IdentityError.InvalidPassword -> "パスワードは8〜64文字で入力してください"
            IdentityError.DuplicateLoginId -> "このIDは登録済みです。別のIDを入力してください"
            IdentityError.InvalidCredentials, IdentityError.Unauthenticated -> "IDまたはパスワードが正しくありません"
            IdentityError.Unavailable -> "処理に失敗しました。時間をおいてやり直してください"
        }
        val status = when (error) {
            null -> HttpStatusCode.OK
            IdentityError.DuplicateLoginId -> HttpStatusCode.Conflict
            IdentityError.InvalidCredentials, IdentityError.Unauthenticated -> HttpStatusCode.Unauthorized
            IdentityError.Unavailable -> HttpStatusCode.ServiceUnavailable
            else -> HttpStatusCode.BadRequest
        }
        val csrf = csrfToken()
        call.respondHtml(status) {
            identityPage(title) {
                p { attributes["role"] = "alert"; +message }
                form(action = action, method = FormMethod.post) {
                    csrfField(csrf)
                    label {
                        +"ID "
                        textInput(name = "id") {
                            value = loginId
                            pattern = "[a-z0-9]{8,32}"
                            attributes["minlength"] = "8"
                            attributes["maxlength"] = "32"
                            attributes["autocomplete"] = "username"
                            required = true
                        }
                    }
                    label {
                        +"パスワード（8〜64文字） "
                        passwordInput(name = "password") {
                            attributes["autocomplete"] = if (signup) "new-password" else "current-password"
                            required = true
                        }
                    }
                    button { +title }
                }
                a(href = if (signup) "/signin" else "/signup") {
                    +(if (signup) "Signinへ" else "新規登録")
                }
            }
        }
    }

    private fun RoutingContext.sessionCookie(): String? =
        call.request.cookies[SESSION_COOKIE]

    private fun RoutingContext.csrfToken(): String {
        val existing = call.request.cookies[CSRF_COOKIE]?.takeIf(tokenPattern::matches)
        return existing ?: tokens.generate().also { setCookie(CSRF_COOKIE, it, COOKIE_LIFETIME) }
    }

    private fun RoutingContext.setCookie(name: String, value: String, maxAge: Int) {
        call.response.cookies.append(Cookie(
            name = name, value = value, encoding = CookieEncoding.RAW,
            maxAge = maxAge, path = "/", secure = true, httpOnly = true,
            extensions = mapOf("SameSite" to "Lax"),
        ))
    }

    private fun RoutingContext.clearSessionCookie() = setCookie(SESSION_COOKIE, "", 0)
    private suspend fun RoutingContext.redirect(location: String) {
        call.response.headers.append(HttpHeaders.Location, location)
        call.respond(HttpStatusCode.SeeOther)
    }
    private suspend fun RoutingContext.unavailable() {
        call.respondText("処理に失敗しました。時間をおいてやり直してください", status = HttpStatusCode.ServiceUnavailable)
    }
}

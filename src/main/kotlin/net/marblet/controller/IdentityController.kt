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
import kotlinx.html.*

class IdentityController(private val identities: IdentityUseCases, private val security: BrowserSecurity) {
    fun Route.routes() {
        get("/signup") { renderForm(signup = true) }
        get("/signin") { renderForm(signup = false) }

        post("/signup") {
            val form = security.checkedForm(call) ?: return@post
            identities.signup(form["id"].orEmpty(), form["password"].orEmpty()).fold(
                { renderForm(true, it, form["id"].orEmpty()) },
                { redirect("/signin") },
            )
        }
        post("/signin/password") {
            val form = security.checkedForm(call) ?: return@post
            identities.signin(
                form["id"].orEmpty(), form["password"].orEmpty(),
                security.sessionCookie(call),
            ).fold(
                { renderForm(false, it, form["id"].orEmpty()) },
                { issued ->
                    security.setSessionCookie(call, issued.cookieValue)
                    redirect("/")
                },
            )
        }
        get("/") {
            identities.authenticate(security.sessionCookie(call)).fold(
                { error ->
                    if (error == IdentityError.Unauthenticated) redirect("/signin")
                    else unavailable()
                },
                { user ->
                    val csrf = security.csrfToken(call)
                    call.respondHtml {
                        identityPage("アカウント") {
                            p { +"${user.loginId.value} としてログイン中" }
                            a(href = "/passkeys") { +"登録済みパスキー" }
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
            security.checkedForm(call) ?: return@post
            identities.signout(security.sessionCookie(call)).fold(
                { unavailable() },
                { security.clearSessionCookie(call); redirect("/signin") },
            )
        }
        post("/sessions/revoke") {
            security.checkedForm(call) ?: return@post
            identities.revokeAll(security.sessionCookie(call)).fold(
                { error ->
                    if (error == IdentityError.Unauthenticated) {
                        security.clearSessionCookie(call)
                        redirect("/signin")
                    } else unavailable()
                },
                { security.clearSessionCookie(call); redirect("/signin") },
            )
        }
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
            IdentityError.InvalidPasskey, IdentityError.DuplicatePasskey -> "パスキーの処理に失敗しました"
            IdentityError.Unavailable -> "処理に失敗しました。時間をおいてやり直してください"
        }
        val status = when (error) {
            null -> HttpStatusCode.OK
            IdentityError.DuplicateLoginId -> HttpStatusCode.Conflict
            IdentityError.InvalidCredentials, IdentityError.Unauthenticated -> HttpStatusCode.Unauthorized
            IdentityError.Unavailable -> HttpStatusCode.ServiceUnavailable
            else -> HttpStatusCode.BadRequest
        }
        val csrf = security.csrfToken(call)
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
                if (!signup) a(href = "/signin/passkeys") { +"パスキーでログイン" }
                a(href = if (signup) "/signin" else "/signup") {
                    +(if (signup) "Signinへ" else "新規登録")
                }
            }
        }
    }

    private suspend fun RoutingContext.redirect(location: String) {
        call.response.headers.append(HttpHeaders.Location, location)
        call.respond(HttpStatusCode.SeeOther)
    }
    private suspend fun RoutingContext.unavailable() {
        call.respondText("処理に失敗しました。時間をおいてやり直してください", status = HttpStatusCode.ServiceUnavailable)
    }
}

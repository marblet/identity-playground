package net.marblet.controller

import arrow.core.Either
import com.fasterxml.jackson.core.StreamReadFeature
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.json.JsonMapper
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import net.marblet.usecase.SecretTokens
import java.security.MessageDigest

internal object HttpJson {
    val mapper: JsonMapper = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build()
}

class BrowserSecurity(private val tokens: SecretTokens) {
    private val csrfPattern = Regex("[A-Za-z0-9_-]{43}")

    fun sessionCookie(call: ApplicationCall): String? = call.request.cookies[SESSION_COOKIE]
    fun csrfToken(call: ApplicationCall): String = call.request.cookies[CSRF_COOKIE]?.takeIf(csrfPattern::matches)
        ?: tokens.generate().also { setCookie(call, CSRF_COOKIE, it, 604800) }
    fun setSessionCookie(call: ApplicationCall, value: String) = setCookie(call, SESSION_COOKIE, value, 604800)
    fun clearSessionCookie(call: ApplicationCall) = setCookie(call, SESSION_COOKIE, "", 0)

    suspend fun checkedForm(call: ApplicationCall): Parameters? {
        if (call.request.contentType().withoutParameters() != ContentType.Application.FormUrlEncoded) {
            call.respond(HttpStatusCode.UnsupportedMediaType); return null
        }
        val form = Either.catch { call.receiveParameters() }.getOrNull()
        if (form == null || form.names().any { form.getAll(it)?.size != 1 }) {
            call.respondText("入力が不正です", status = HttpStatusCode.BadRequest); return null
        }
        if (!checkCsrf(call, form["csrf"])) return null
        return form
    }

    suspend fun checkedJson(call: ApplicationCall): JsonNode? {
        if (call.request.contentType().withoutParameters() != ContentType.Application.Json) {
            call.respond(HttpStatusCode.UnsupportedMediaType); return null
        }
        if (!checkCsrf(call, call.request.headers["X-CSRF-Token"])) return null
        if ((call.request.headers[HttpHeaders.ContentLength]?.toLongOrNull() ?: 0) > 65536) {
            call.respond(HttpStatusCode.PayloadTooLarge); return null
        }
        val json = Either.catch {
            val text = call.receiveText()
            if (text.length > 65536) null else HttpJson.mapper.readTree(text)
        }.getOrNull()
        if (json == null || !json.isObject) {
            call.respondText("入力が不正です", status = HttpStatusCode.BadRequest); return null
        }
        return json
    }

    private suspend fun checkCsrf(call: ApplicationCall, submitted: String?): Boolean {
        val cookie = call.request.cookies[CSRF_COOKIE]
        if (cookie != null && submitted != null && csrfPattern.matches(cookie) && csrfPattern.matches(submitted) &&
            MessageDigest.isEqual(cookie.toByteArray(), submitted.toByteArray())) return true
        call.respondText("画面を再読み込みしてやり直してください", status = HttpStatusCode.Forbidden)
        return false
    }

    private fun setCookie(call: ApplicationCall, name: String, value: String, maxAge: Int) {
        call.response.cookies.append(Cookie(name, value, CookieEncoding.RAW, maxAge = maxAge,
            path = "/", secure = true, httpOnly = true, extensions = mapOf("SameSite" to "Lax")))
    }

    companion object {
        private const val SESSION_COOKIE = "__Host-identity_session"
        private const val CSRF_COOKIE = "__Host-identity_csrf"
    }
}

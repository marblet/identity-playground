package net.marblet.usecase

import arrow.core.Either
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import net.marblet.domain.*
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class IdentityUseCasesTest : StringSpec({
    "Signupはユーザとハッシュのみを作成し自動ログインしない" {
        val f = Fixture()
        f.signup() shouldBe Either.Right(Unit)
        f.store.users.size shouldBe 1
        f.store.passwords.size shouldBe 1
        f.store.users.values.single().globalSessionId shouldBe null
        f.store.sessions.size shouldBe 0
        f.store.passwords.values.single().hash shouldNotBe "Secret 123!"
    }
    "重複登録はユーザとパスワードを上書きしない" {
        val f = Fixture()
        f.signup()
        val stored = f.store.passwords.values.single().hash
        f.signup(password = "Another password") shouldBe Either.Left(IdentityError.DuplicateLoginId)
        f.store.users.size shouldBe 1
        f.store.passwords.values.single().hash shouldBe stored
    }
    "同一IDの同時登録は1件だけ成功する" {
        val f = Fixture()
        Executors.newFixedThreadPool(4).use { pool ->
            val results = pool.invokeAll(List(12) { Callable { f.signup() } }).map { it.get() }
            results.count { it.isRight() } shouldBe 1
            results.count { it == Either.Left(IdentityError.DuplicateLoginId) } shouldBe 11
        }
        f.store.users.size shouldBe 1
        f.store.passwords.size shouldBe 1
    }
    "入力不正ではハッシュや保存を行わない" {
        val f = Fixture()
        f.signup("Abcdefgh") shouldBe Either.Left(IdentityError.InvalidLoginId)
        f.signup(password = "short") shouldBe Either.Left(IdentityError.InvalidPassword)
        f.passwords.hashCalls shouldBe 0
        f.store.users.size shouldBe 0
    }
    "ハッシュ失敗で登録を残さない" {
        val f = Fixture()
        f.passwords.fail = true
        f.signup() shouldBe Either.Left(IdentityError.Unavailable)
        f.store.users.size shouldBe 0
        f.store.passwords.size shouldBe 0
    }
    "登録の保存失敗で一部のデータを残さない" {
        val f = Fixture()
        f.store.failCommit = true
        f.signup() shouldBe Either.Left(IdentityError.Unavailable)
        f.store.users.size shouldBe 0
        f.store.passwords.size shouldBe 0
    }
    "Signinは新しいセッションIDをエンコードしてCookieに渡す" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        val session = f.store.sessions.values.single()
        f.codec.decode(token).success() shouldBe session.id
        token shouldNotBe session.id.toString()
        session.globalSessionId shouldBe f.store.users.values.single().globalSessionId
        session.expiresAt shouldBe f.clock.now.plusSeconds(86400)
        f.service.authenticate(token).success().loginId.value shouldBe "alice123"
    }
    "別端末のSigninはグローバルIDを共有し各セッションを新規作成する" {
        val f = Fixture()
        f.signup()
        val first = f.token()
        val global = f.store.users.values.single().globalSessionId
        val second = f.token()
        first shouldNotBe second
        f.store.sessions.size shouldBe 2
        f.store.users.values.single().globalSessionId shouldBe global
        f.service.authenticate(first).isRight() shouldBe true
        f.service.authenticate(second).isRight() shouldBe true
    }
    "同時Signinでも有効なグローバルIDは1つ" {
        val f = Fixture()
        f.signup()
        Executors.newFixedThreadPool(4).use { pool ->
            val tokens = pool.invokeAll(List(8) { Callable { f.token() } }).map { it.get() }
            tokens.distinct().size shouldBe 8
            tokens.forEach { f.service.authenticate(it).isRight() shouldBe true }
        }
        f.store.sessions.values.map { it.globalSessionId }.distinct().size shouldBe 1
    }
    "未登録IDとパスワード不一致は同じ失敗でセッションを変更しない" {
        val f = Fixture()
        f.signup()
        f.signin("unknown1") shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.signin(password = "WrongPass") shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.passwords.dummyCalls shouldBe 1
        f.store.users.values.single().globalSessionId shouldBe null
        f.store.sessions.size shouldBe 0
    }
    "パスワード未設定も同じ認証失敗" {
        val f = Fixture()
        f.signup()
        f.store.passwords = emptyMap()
        f.signin() shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.passwords.dummyCalls shouldBe 1
        f.store.sessions.size shouldBe 0
    }
    "Signinの入力不正は認証失敗として扱う" {
        val f = Fixture()
        f.signup()
        f.signin("ALICE123") shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.signin(password = "short") shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.store.sessions.size shouldBe 0
    }
    "パスワードの空白・文字種を変換せず照合する" {
        val f = Fixture()
        f.signup(password = " パスワード🔑 ")
        f.signin(password = " パスワード🔑 ").isRight() shouldBe true
        f.signin(password = "パスワード🔑 ") shouldBe Either.Left(IdentityError.InvalidCredentials)
    }
    "認証の依存先障害を成功としない" {
        val f = Fixture()
        f.signup()
        f.passwords.fail = true
        f.signin() shouldBe Either.Left(IdentityError.Unavailable)
        f.store.sessions.size shouldBe 0
    }
    "保存失敗では新セッションとグローバルIDを残さない" {
        val f = Fixture()
        f.signup()
        f.store.failCommit = true
        f.signin() shouldBe Either.Left(IdentityError.Unavailable)
        f.store.users.values.single().globalSessionId shouldBe null
        f.store.sessions.size shouldBe 0
    }
    "再ログインはそのブラウザの旧セッションだけを失効する" {
        val f = Fixture()
        f.signup()
        val first = f.token()
        val other = f.token()
        val replacement = f.token(previous = first)
        f.service.authenticate(first) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.authenticate(other).isRight() shouldBe true
        f.service.authenticate(replacement).isRight() shouldBe true
    }
    "別アカウントへの切り替えでも操作元の旧Cookieを無効にする" {
        val f = Fixture()
        f.signup()
        f.signup("bob12345")
        val previous = f.token()
        val replacement = f.signin("bob12345", previous = previous).success().cookieValue
        f.service.authenticate(previous) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.authenticate(replacement).success().loginId.value shouldBe "bob12345"
    }
    "認証失敗で既存セッションを失効しない" {
        val f = Fixture()
        f.signup()
        val first = f.token()
        f.signin(password = "WrongPass", previous = first).isLeft() shouldBe true
        f.service.authenticate(first).isRight() shouldBe true
    }
    "再ログインの保存失敗は旧セッションの失効もロールバックする" {
        val f = Fixture()
        f.signup()
        val first = f.token()
        f.store.failCommit = true
        f.signin(previous = first) shouldBe Either.Left(IdentityError.Unavailable)
        f.store.failCommit = false
        f.store.sessions.size shouldBe 1
        f.service.authenticate(first).isRight() shouldBe true
    }
    "認証しても期限を延長せず24時間後に拒否する" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        val expiry = f.store.sessions.values.single().expiresAt
        f.clock.now = expiry.minusSeconds(1)
        f.service.authenticate(token).isRight() shouldBe true
        f.store.sessions.values.single().expiresAt shouldBe expiry
        f.clock.now = expiry
        f.service.authenticate(token) shouldBe Either.Left(IdentityError.Unauthenticated)
    }
    "Cookieなし・復号できないCookieは認証できない" {
        val f = Fixture()
        listOf(null, "", "unknown").forEach {
            f.service.authenticate(it) shouldBe Either.Left(IdentityError.Unauthenticated)
        }
    }
    "Signoutは対象だけを失効してグローバルと他端末を保つ" {
        val f = Fixture()
        f.signup()
        val first = f.token()
        val other = f.token()
        val global = f.store.users.values.single().globalSessionId
        f.service.signout(first) shouldBe Either.Right(Unit)
        f.service.authenticate(first) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.authenticate(other).isRight() shouldBe true
        f.store.users.values.single().globalSessionId shouldBe global
    }
    "SignoutはCookieなし・未知・失効済み・期限切れでも繰り返し成功する" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.clock.now = f.clock.now.plusSeconds(86400)
        listOf(null, "unknown", token, token).forEach { f.service.signout(it) shouldBe Either.Right(Unit) }
    }
    "Signoutの保存失敗は成功とせずセッションを維持する" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.store.failCommit = true
        f.service.signout(token) shouldBe Either.Left(IdentityError.Unavailable)
        f.store.failCommit = false
        f.service.authenticate(token).isRight() shouldBe true
    }
    "全端末失効は自分の全端末だけを拒否する" {
        val f = Fixture()
        f.signup()
        f.signup("bob12345")
        val first = f.token()
        val other = f.token()
        val bob = f.signin("bob12345").success().cookieValue
        f.service.revokeAll(first) shouldBe Either.Right(Unit)
        f.service.authenticate(first) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.authenticate(other) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.authenticate(bob).isRight() shouldBe true
    }
    "全端末失効後に再ログインしても古い端末は復活しない" {
        val f = Fixture()
        f.signup()
        val old = f.token()
        val global = f.store.users.values.single().globalSessionId
        f.service.revokeAll(old)
        val fresh = f.token()
        f.store.users.values.single().globalSessionId shouldNotBe global
        f.service.authenticate(fresh).isRight() shouldBe true
        f.service.authenticate(old) shouldBe Either.Left(IdentityError.Unauthenticated)
    }
    "無効なセッションでは全端末失効できない" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.service.revokeAll(null) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.revokeAll("unknown") shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.authenticate(token).isRight() shouldBe true
    }
    "全端末失効の保存失敗は変更をロールバックする" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.store.failCommit = true
        f.service.revokeAll(token) shouldBe Either.Left(IdentityError.Unavailable)
        f.store.failCommit = false
        f.service.authenticate(token).isRight() shouldBe true
    }
    "パスワード変更はハッシュ更新と全端末失効を同時に行う" {
        val f = Fixture()
        f.signup()
        val first = f.token()
        val other = f.token()
        f.service.changePassword(first, "Secret 123!", "Replacement1") shouldBe Either.Right(Unit)
        f.service.authenticate(first).isLeft() shouldBe true
        f.service.authenticate(other).isLeft() shouldBe true
        f.signin() shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.signin(password = "Replacement1").isRight() shouldBe true
    }
    "パスワード変更の保存失敗ではパスワードもセッションも維持する" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.store.failCommit = true
        f.service.changePassword(token, "Secret 123!", "Replacement1") shouldBe Either.Left(IdentityError.Unavailable)
        f.store.failCommit = false
        f.service.authenticate(token).isRight() shouldBe true
        f.signin().isRight() shouldBe true
        f.signin(password = "Replacement1").isLeft() shouldBe true
    }
    "現在のパスワード不一致では変更も失効もしない" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.service.changePassword(token, "WrongPass", "Replacement1") shouldBe Either.Left(IdentityError.InvalidCredentials)
        f.service.authenticate(token).isRight() shouldBe true
        f.signin().isRight() shouldBe true
    }
    "無効な新パスワードでは変更しない" {
        val f = Fixture()
        f.signup()
        val token = f.token()
        f.service.changePassword(token, "Secret 123!", "short") shouldBe Either.Left(IdentityError.InvalidPassword)
        f.service.authenticate(token).isRight() shouldBe true
    }
    "読み込み障害も未認証と混同しない" {
        val f = Fixture()
        f.store.failRead = true
        f.service.authenticate("token") shouldBe Either.Left(IdentityError.Unavailable)
        f.service.signout("token") shouldBe Either.Left(IdentityError.Unavailable)
    }
    "暗号化失敗ではグローバルセッションもデバイスセッションも残さない" {
        val f = Fixture()
        f.signup()
        f.codec.failEncode = true
        f.signin() shouldBe Either.Left(IdentityError.Unavailable)
        f.store.users.values.single().globalSessionId shouldBe null
        f.store.sessions.size shouldBe 0
    }
    "再ログインの暗号化失敗で旧セッションを失効しない" {
        val f = Fixture()
        f.signup()
        val old = f.token()
        f.codec.failEncode = true
        f.signin(previous = old) shouldBe Either.Left(IdentityError.Unavailable)
        f.service.authenticate(old).isRight() shouldBe true
        f.store.sessions.size shouldBe 1
    }
    "復号できてもDBに存在しないセッションIDでは認証できない" {
        val f = Fixture()
        val missing = f.codec.encode(java.util.UUID.randomUUID()).success()
        f.service.authenticate(missing) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.signout(missing) shouldBe Either.Right(Unit)
    }
    "不正な旧Cookieでも正しい認証情報なら再ログインできる" {
        val f = Fixture()
        f.signup()
        val fresh = f.signin(previous = "tampered").success().cookieValue
        f.service.authenticate(fresh).isRight() shouldBe true
    }
    "復号のシステム障害は未認証やログアウト成功と混同しない" {
        val f = Fixture()
        f.signup()
        val cookie = f.token()
        f.codec.failDecode = true
        f.service.authenticate(cookie) shouldBe Either.Left(IdentityError.Unavailable)
        f.service.signout(cookie) shouldBe Either.Left(IdentityError.Unavailable)
        f.service.revokeAll(cookie) shouldBe Either.Left(IdentityError.Unavailable)
        f.signin(previous = cookie) shouldBe Either.Left(IdentityError.Unavailable)
        f.store.sessions.size shouldBe 1
    }

})

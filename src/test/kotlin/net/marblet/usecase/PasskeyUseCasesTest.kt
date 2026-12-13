package net.marblet.usecase

import arrow.core.Either
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import net.marblet.domain.*
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class PasskeyUseCasesTest : StringSpec({
    "一覧と登録開始はログイン必須" {
        val f = PasskeyFixture()
        f.service.list(null) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.service.startRegistration(null, f.browser) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.ceremonies.pending.size shouldBe 0
    }
    "登録で公開鍵と所有者を保存しセッションを変更しない" {
        val f = PasskeyFixture()
        val before = f.store.sessions
        f.register()
        f.store.passkeys.values.single().userId shouldBe f.identity.service.authenticate(f.cookie).success().id
        f.store.passkeys.values.single().publicKeyCose shouldBe "fake-cose-key"
        f.store.passkeys.values.single().lastUsedAt shouldBe null
        f.store.sessions shouldBe before
    }
    "一覧はログイン中の本人の鍵だけ返す" {
        val f = PasskeyFixture()
        f.register()
        f.identity.signup("bob12345")
        val bob = f.identity.signin("bob12345").success().cookieValue
        f.service.list(bob).success().size shouldBe 0
        f.service.list(f.cookie).success().size shouldBe 1
    }
    "複数登録でき既存の鍵を除外候補として渡す" {
        val f = PasskeyFixture()
        f.register("first")
        f.register("second")
        f.web.excluded.map { it.credentialId } shouldBe listOf("first")
        f.service.list(f.cookie).success().size shouldBe 2
    }
    "同じcredential IDの登録は上書きしない" {
        val f = PasskeyFixture()
        f.register()
        val offered = f.start()
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "credential1") shouldBe Either.Left(IdentityError.DuplicatePasskey)
        f.store.passkeys.size shouldBe 1
    }
    "他ユーザが同じcredential IDを登録しても所有者を変更しない" {
        val f = PasskeyFixture()
        f.register()
        val original = f.store.passkeys["credential1"]
        f.identity.signup("bob12345")
        val bob = f.identity.signin("bob12345").success().cookieValue
        val offered = f.service.startRegistration(bob, f.browser).success()
        f.service.finishRegistration(bob, f.browser, offered.requestId, "credential1") shouldBe Either.Left(IdentityError.DuplicatePasskey)
        f.store.passkeys["credential1"] shouldBe original
    }
    "期限切れchallengeは拒否し消費する" {
        val f = PasskeyFixture()
        val offered = f.start()
        f.clock.now = f.clock.now.plusSeconds(300)
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
        f.ceremonies.pending.size shouldBe 0
    }
    "別ブラウザでのchallenge利用は拒否する" {
        val f = PasskeyFixture()
        f.service.finishRegistration(f.cookie, "other-browser", f.start().requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
        f.store.passkeys.size shouldBe 0
    }
    "登録開始後にログアウトすると登録できない" {
        val f = PasskeyFixture()
        val offered = f.start()
        f.identity.service.signout(f.cookie)
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.Unauthenticated)
        f.store.passkeys.size shouldBe 0
    }
    "同じユーザでも別のデバイスセッションでは登録を完了できない" {
        val f = PasskeyFixture()
        val offered = f.start()
        val other = f.identity.token()
        f.service.finishRegistration(other, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
    "別ユーザでは登録を完了できない" {
        val f = PasskeyFixture()
        val offered = f.start()
        f.identity.signup("bob12345")
        val bob = f.identity.signin("bob12345").success().cookieValue
        f.service.finishRegistration(bob, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
    "登録と認証のchallengeは混用できない" {
        val f = PasskeyFixture()
        val registration = f.start()
        f.service.finishAuthentication(null, f.browser, registration.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
        val authentication = f.service.startAuthentication(f.browser).success()
        f.service.finishRegistration(f.cookie, f.browser, authentication.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
    "検証失敗した登録challengeは再利用できない" {
        val f = PasskeyFixture()
        val offered = f.start()
        f.web.invalid = true
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "key").isLeft() shouldBe true
        f.web.invalid = false
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
        f.store.passkeys.size shouldBe 0
    }
    "登録の保存失敗で鍵を残さずchallengeも再利用できない" {
        val f = PasskeyFixture()
        val offered = f.start()
        f.store.failCommit = true
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.Unavailable)
        f.store.passkeys.size shouldBe 0
        f.store.failCommit = false
        f.service.finishRegistration(f.cookie, f.browser, offered.requestId, "key") shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
    "認証開始にはログイン不要でセッションも作成しない" {
        val f = PasskeyFixture()
        val before = f.store.sessions
        f.service.startAuthentication(f.browser).isRight() shouldBe true
        f.store.sessions shouldBe before
    }
    "パスキー認証で利用日時更新と新セッションを同時に作成する" {
        val f = PasskeyFixture()
        f.register()
        f.clock.now = f.clock.now.plusSeconds(10)
        val cookie = f.signin().success().cookieValue
        f.store.passkeys.values.single().lastUsedAt shouldBe f.clock.now
        f.identity.service.authenticate(cookie).success().loginId.value shouldBe "alice123"
        f.store.sessions.size shouldBe 2
    }
    "パスキー再ログインで操作元の旧セッションだけを失効する" {
        val f = PasskeyFixture()
        f.register()
        val other = f.identity.token()
        val fresh = f.signin(previous = f.cookie).success().cookieValue
        f.identity.service.authenticate(f.cookie) shouldBe Either.Left(IdentityError.Unauthenticated)
        f.identity.service.authenticate(other).isRight() shouldBe true
        f.identity.service.authenticate(fresh).isRight() shouldBe true
    }
    "不明なcredential IDは認証できない" {
        val f = PasskeyFixture()
        f.signin("missing") shouldBe Either.Left(IdentityError.InvalidPasskey)
        f.store.sessions.size shouldBe 1
    }
    "不正な署名は認証できず利用情報も更新しない" {
        val f = PasskeyFixture()
        f.register()
        f.web.invalid = true
        f.signin() shouldBe Either.Left(IdentityError.InvalidPasskey)
        f.store.passkeys.values.single().lastUsedAt shouldBe null
        f.store.sessions.size shouldBe 1
    }
    "認証challengeを再送しても二重ログインできない" {
        val f = PasskeyFixture()
        f.register()
        val offered = f.service.startAuthentication(f.browser).success()
        f.service.finishAuthentication(null, f.browser, offered.requestId, "credential1").isRight() shouldBe true
        f.service.finishAuthentication(null, f.browser, offered.requestId, "credential1") shouldBe Either.Left(IdentityError.InvalidPasskey)
        f.store.sessions.size shouldBe 2
    }
    "同じchallengeの並行送信は1件だけ成功する" {
        val f = PasskeyFixture()
        f.register()
        val offered = f.service.startAuthentication(f.browser).success()
        Executors.newFixedThreadPool(4).use { executor ->
            val results = executor.invokeAll(List(8) { Callable {
                f.service.finishAuthentication(null, f.browser, offered.requestId, "credential1")
            } }).map { it.get() }
            results.count { it.isRight() } shouldBe 1
        }
        f.store.sessions.size shouldBe 2
    }
    "認証の保存失敗で利用情報・旧セッション失効・新セッションをロールバックする" {
        val f = PasskeyFixture()
        f.register()
        f.store.failCommit = true
        f.signin(previous = f.cookie) shouldBe Either.Left(IdentityError.Unavailable)
        f.store.failCommit = false
        f.store.passkeys.values.single().lastUsedAt shouldBe null
        f.store.sessions.size shouldBe 1
        f.identity.service.authenticate(f.cookie).isRight() shouldBe true
    }
    "Cookie暗号化失敗でも認証の部分更新を残さない" {
        val f = PasskeyFixture()
        f.register()
        f.identity.codec.failEncode = true
        f.signin(previous = f.cookie) shouldBe Either.Left(IdentityError.Unavailable)
        f.store.passkeys.values.single().lastUsedAt shouldBe null
        f.identity.service.authenticate(f.cookie).isRight() shouldBe true
    }
    "全端末失効後でも登録済みパスキーで新しく認証できる" {
        val f = PasskeyFixture()
        f.register()
        f.identity.service.revokeAll(f.cookie)
        val cookie = f.signin().success().cookieValue
        f.identity.service.authenticate(cookie).isRight() shouldBe true
        f.identity.service.authenticate(f.cookie).isLeft() shouldBe true
    }
    "challenge保存障害とオプション生成障害を成功にしない" {
        val f = PasskeyFixture()
        f.ceremonies.fail = true
        f.service.startAuthentication(f.browser) shouldBe Either.Left(IdentityError.Unavailable)
        f.ceremonies.fail = false
        f.web.failOptions = true
        f.service.startAuthentication(f.browser) shouldBe Either.Left(IdentityError.Unavailable)
        f.ceremonies.pending.size shouldBe 0
    }
})

package net.marblet.domain

import arrow.core.Either
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import java.time.Instant
import java.util.UUID

class IdentityTest : StringSpec({
    listOf("abcdefgh", "01234567", "a1".repeat(16)).forEach { value ->
        "IDを受理する: $value" { LoginId.parse(value).getOrNull()?.value shouldBe value }
    }
    listOf("", "a".repeat(7), "a".repeat(33), "Abcdefgh", "abcdefgh ", " abcdefgh", "abcd-123", "ａｂｃｄｅｆｇｈ", "abcdefgh\n").forEachIndexed { i, value ->
        "不正なIDを拒否する: $i" { LoginId.parse(value) shouldBe Either.Left(IdentityError.InvalidLoginId) }
    }
    listOf("a".repeat(8), "a".repeat(64), "        ", "日本語のパスワード", "🔑".repeat(64), " Secret1 ").forEachIndexed { i, value ->
        "パスワードを変換せず受理する: $i" { Password.parse(value).getOrNull()?.value shouldBe value }
    }
    listOf("", "a".repeat(7), "a".repeat(65), "🔑".repeat(65)).forEachIndexed { i, value ->
        "長さ範囲外のパスワードを拒否する: $i" {
            Password.parse(value) shouldBe Either.Left(IdentityError.InvalidPassword)
        }
    }
    "パスワードの文字列表現に秘密を含めない" {
        Password.parse("Secret123").getOrNull().toString() shouldBe "[REDACTED]"
    }

    val now = Instant.parse("2026-12-13T00:00:00Z")
    val user = User(UUID.randomUUID(), LoginId.parse("alice123").getOrNull()!!, UUID.randomUUID(), now)
    val session = DeviceSession.create(UUID.randomUUID(), user.id, user.globalSessionId!!, now)

    "セッションは作成から24時間" { session.expiresAt shouldBe now.plusSeconds(86400) }
    "作成時刻から期限の直前まで有効" {
        session.isValid(user, now) shouldBe true
        session.isValid(user, now.plusSeconds(86399)) shouldBe true
    }
    "期限ちょうどから無効" {
        session.isValid(user, session.expiresAt) shouldBe false
        session.isValid(user, session.expiresAt.plusSeconds(1)) shouldBe false
    }
    "作成前の時刻は無効" { session.isValid(user, now.minusSeconds(1)) shouldBe false }
    "個別失効したセッションは無効" { session.revoke(now).isValid(user, now) shouldBe false }
    "失効は冪等で最初の日時を保つ" { session.revoke(now).revoke(now.plusSeconds(1)).revokedAt shouldBe now }
    "グローバル失効で無効" { session.isValid(user.copy(globalSessionId = null), now) shouldBe false }
    "新しいグローバルIDで古いセッションは復活しない" {
        session.isValid(user.copy(globalSessionId = UUID.randomUUID()), now) shouldBe false
    }
    "他ユーザのグローバルIDと一致しても無効" {
        session.isValid(user.copy(id = UUID.randomUUID()), now) shouldBe false
    }

})

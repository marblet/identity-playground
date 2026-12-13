package net.marblet.domain

import arrow.core.Either
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import java.time.Instant
import java.util.UUID

class PasskeyTest : StringSpec({
    val now = Instant.parse("2026-12-13T00:00:00Z")
    val passkey = Passkey("credential", UUID.randomUUID(), "cose", 0, emptySet(), true, true, now)
    "同期パスキーはカウンタ0のままでも利用できる" {
        passkey.used(0, true, true, now).getOrNull()?.lastUsedAt shouldBe now
    }
    "同期パスキーのカウンタが戻っても最大値を保持する" {
        passkey.copy(signatureCount = 10).used(2, true, false, now).getOrNull()?.signatureCount shouldBe 10
    }
    "バックアップ可否の変更は拒否する" {
        passkey.used(0, false, false, now) shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
    "バックアップ不可なのにバックアップ済みは拒否する" {
        passkey.copy(backupEligible = false, backedUp = false).used(0, false, true, now) shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
    "非同期鍵はカウンタ増加を要求する" {
        val local = passkey.copy(backupEligible = false, backedUp = false, signatureCount = 3)
        local.used(3, false, false, now) shouldBe Either.Left(IdentityError.InvalidPasskey)
        local.used(2, false, false, now) shouldBe Either.Left(IdentityError.InvalidPasskey)
        local.used(4, false, false, now).isRight() shouldBe true
    }
    "カウンタ非対応の非同期鍵も0から0なら利用できる" {
        passkey.copy(backupEligible = false, backedUp = false).used(0, false, false, now).isRight() shouldBe true
    }
    "署名カウンタの範囲外は拒否する" {
        passkey.used(-1, true, true, now) shouldBe Either.Left(IdentityError.InvalidPasskey)
        passkey.used(0x100000000L, true, true, now) shouldBe Either.Left(IdentityError.InvalidPasskey)
    }
})

package net.marblet.infrastructure

import arrow.core.Either
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import net.marblet.domain.IdentityError
import java.util.Base64
import java.util.UUID

class Aes256GcmSessionCookieCodecTest : StringSpec({
    val key = Base64.getEncoder().encodeToString(ByteArray(32) { it.toByte() })
    fun codec() = Aes256GcmSessionCookieCodec.create(key).getOrNull()!!

    "外部実装で生成したAES-256-GCMの固定ベクトルを復号できる" {
        // Generated with Python cryptography AESGCM, key=00..1f, nonce=00..0b,
        // AAD=__Host-identity_session:v1, plaintext=the UUID's 16 bytes.
        val value = "AQABAgMEBQYHCAkKC1U2gGPX0ZRjF_1Je6PdLhU85SnNqkEdDuHfTqofeBi1"
        codec().decode(value) shouldBe Either.Right(UUID.fromString("12345678-1234-5678-9abc-def012345678"))
    }

    "CookieはセッションIDを復号できる60文字のBase64URL" {
        val codec = codec()
        val id = UUID.randomUUID()
        val value = codec.encode(id).getOrNull()!!
        value.matches(Regex("[A-Za-z0-9_-]{60}")) shouldBe true
        codec.decode(value) shouldBe Either.Right(id)
        value.contains(id.toString()) shouldBe false
    }
    "同じIDでも毎回異なるnonceと暗号文を発行する" {
        val codec = codec()
        val id = UUID.randomUUID()
        val values = List(100) { codec.encode(id).getOrNull()!! }
        values.distinct().size shouldBe 100
        values.map { Base64.getUrlDecoder().decode(it).slice(1..12) }.distinct().size shouldBe 100
        values.forEach { codec.decode(it) shouldBe Either.Right(id) }
    }
    "同じ鍵を設定した別インスタンスで復号できる" {
        val id = UUID.randomUUID()
        val value = codec().encode(id).getOrNull()!!
        codec().decode(value) shouldBe Either.Right(id)
    }
    "nonce・暗号文・認証タグ・バージョンのどのバイトの改ざんも拒否する" {
        val codec = codec()
        val payload = Base64.getUrlDecoder().decode(codec.encode(UUID.randomUUID()).getOrNull()!!)
        payload.indices.forEach { index ->
            val tampered = payload.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            codec.decode(Base64.getUrlEncoder().withoutPadding().encodeToString(tampered)) shouldBe
                Either.Left(IdentityError.Unauthenticated)
        }
    }
    "異なる鍵での復号を拒否する" {
        val value = codec().encode(UUID.randomUUID()).getOrNull()!!
        val otherKey = Base64.getEncoder().encodeToString(ByteArray(32) { 42 })
        val other = Aes256GcmSessionCookieCodec.create(otherKey).getOrNull()!!
        other.decode(value) shouldBe Either.Left(IdentityError.Unauthenticated)
    }
    "未設定時の鍵は起動ごとに独立する" {
        val first = Aes256GcmSessionCookieCodec.create().getOrNull()!!
        val second = Aes256GcmSessionCookieCodec.create().getOrNull()!!
        val value = first.encode(UUID.randomUUID()).getOrNull()!!
        second.decode(value) shouldBe Either.Left(IdentityError.Unauthenticated)
    }
    "不正な形式・旧方式・平文UUID・長過ぎるCookieを拒否する" {
        val codec = codec()
        listOf("", "!".repeat(60), "A".repeat(43), "A".repeat(59), "A".repeat(61), "A".repeat(10000), UUID.randomUUID().toString())
            .forEach { codec.decode(it) shouldBe Either.Left(IdentityError.Unauthenticated) }
    }
    "不正な鍵設定では初期化しない" {
        listOf("", "not-base64!", Base64.getEncoder().encodeToString(ByteArray(16)), Base64.getEncoder().encodeToString(ByteArray(33)))
            .forEach { Aes256GcmSessionCookieCodec.create(it).isLeft() shouldBe true }
    }
})

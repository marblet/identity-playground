# テーブル設計

状態: 壁打ち用の案。RDBを想定し、DB製品・DDLは未決定。

## 構成

4テーブルで構成する。グローバルセッションの現在のIDは`users`に保持する。
`Session`は仕様書のデバイスセッションに相当する。

| テーブル | 役割 | 関係 |
| --- | --- | --- |
| `users` | ユーザ・ログインID・グローバルセッション | ユーザごとに1行 |
| `passwords` | パスワードのハッシュ | `users`と1対0..1。初期Signupでは必ず作成 |
| `sessions` | デバイスセッション | `users`と1対多 |
| `passkeys` | パスキーの公開鍵・利用情報 | `users`と1対多 |

## users

| カラム | 型 | 制約・用途 |
| --- | --- | --- |
| `id` | UUID | PK。内部のユーザ識別子 |
| `login_id` | 文字列(32) | NOT NULL・UNIQUE。小文字英数字8〜32文字 |
| `global_session_id` | UUID | NULL可。現在有効なグローバルセッションのID。NULLは有効なものがない状態 |
| `created_at` | 日時 | NOT NULL。作成日時 |

- 入力するIDと内部の`id`を分ける。
- Signup時は`global_session_id`をNULLとする。ユーザごとに1カラムなので、有効なグローバルセッションは最大1つ。

## passwords

| カラム | 型 | 制約・用途 |
| --- | --- | --- |
| `user_id` | UUID | PK・FK → `users.id` |
| `password_hash` | 文字列 | NOT NULL。Argon2idの方式・バージョン・パラメータ・ソルト・ハッシュを含む形式 |
| `updated_at` | 日時 | NOT NULL。設定・変更日時 |

- 平文パスワードは保存しない。8〜64文字の検証はハッシュ化前に行う。

## sessions

| カラム | 型 | 制約・用途 |
| --- | --- | --- |
| `id` | UUID | PK。セッションの内部識別子 |
| `user_id` | UUID | NOT NULL・FK → `users.id`。検索用インデックスを付ける |
| `global_session_id` | UUID | NOT NULL。発行時の`users.global_session_id`の写し |
| `created_at` | 日時 | NOT NULL。作成日時 |
| `expires_at` | 日時 | NOT NULL。作成日時＋24時間。自動延長なし |
| `revoked_at` | 日時 | NULL可。通常のログアウト時に設定 |

- Cookieの値は[ユーザセッション](../feature/session.md)に従ってセッションIDを暗号化する。復号したIDをPKで検索する。
- `global_session_id`は現在値へのFKにしない。全端末失効後も発行時の値を残し、古いセッションの復活を防ぐ。
- Cookieの期限7日間はCookie属性で管理する。DBのセッション期限は24時間とする。

## 作成・失効・検証

- Signup: `users`と`passwords`を同じトランザクションで作成する。セッションは作らない。ID重複はUNIQUE制約でも防ぐ。
- Signin: 認証成功後、グローバルIDがNULLなら新しいIDを設定し、デバイスセッションを作成する。
- 通常のログアウト: 対象の`sessions.revoked_at`を設定する。
- 全端末失効: `users.global_session_id`をNULLにする。デバイスセッションの全件更新は不要。
- パスワード変更: ハッシュ更新と全端末失効を同じトランザクションで行う。
- 同じユーザのSignin・パスワード変更・全端末失効は、ユーザ行のロックなどで直列化する。認証確認とセッション発行の間に変更・失効を取りこぼさない。
- セッションの有効条件: Cookieの復号・改ざん検証に成功し、対応するセッションが存在して未失効で、現在時刻が`expires_at`未満、かつグローバルIDがユーザの現在値と一致すること。全端末失効後のSigninでは新しいグローバルIDを発行する。

## passkeys

| カラム | 型 | 制約・用途 |
| --- | --- | --- |
| `credential_id` | バイナリ | PK。WebAuthnのcredential ID。スタブではBase64URL文字列 |
| `user_id` | UUID | NOT NULL・FK → `users.id`。所有者 |
| `public_key_cose` | バイナリ | NOT NULL。ES256のCOSE公開鍵。スタブではBase64URL文字列 |
| `signature_count` | 整数 | NOT NULL。署名カウンタ |
| `transports` | 文字列集合 | NOT NULL。認証器の対応transport |
| `backup_eligible` | 真偽値 | NOT NULL。バックアップ可否 |
| `backed_up` | 真偽値 | NOT NULL。バックアップ状態 |
| `created_at` | 日時 | NOT NULL。登録日時 |
| `last_used_at` | 日時 | NULL可。最終認証日時 |

- credential IDの一意性は全ユーザ間で保証し、重複時は上書きしない。
- 認証成功時の利用情報更新とデバイスセッション作成は同じトランザクションで行う。
- WebAuthnのchallengeは別の一時ストアで管理する。処理ID・開始ブラウザ・処理種別・検証用コンテキスト・期限を保持し、登録時はユーザID・デバイスセッションIDも紐付ける。
- challengeの消費は認証データのトランザクションと分ける。検証・保存に失敗しても再利用できない。

## 今回の対象外

- グローバルセッションの履歴。履歴が必要なら専用テーブルへの分離を検討する。
- 外部ID・OIDC連携アプリ・トークン・ログアウト通知のテーブル。各機能の仕様に合わせて追加する。
- 失効済み・期限切れセッションの保持期間と削除方法。

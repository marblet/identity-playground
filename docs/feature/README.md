# 機能要件

機能ごとにMarkdownファイルを作成する。Markdownファイルには必要に応じて以下のことを記載する

- 機能名
- 機能概要
- 機能詳細
  - ドメインロジックに相当
- エンドポイントがある場合
  - エンドポイントとその役割
  - エンドポイントごとの処理フロー
    - ユースケースに相当

## エンドポイント

ブラウザのフォーム送信を基本とし、WebAuthnのoptions・verifyはJSONを使う。入力はリクエストボディで受け取り、更新処理はPOSTとする。

| メソッド | パス | 役割 | 認証 |
| --- | --- | --- | --- |
| GET | `/` | 認証後の画面 | 必須 |
| GET | `/signup` | Signup画面 | 不要 |
| POST | `/signup` | ID・パスワードで登録 | 不要 |
| GET | `/signin` | Signin画面 | 不要 |
| POST | `/signin/password` | パスワード認証・セッションとCookieの発行 | 不要 |
| GET | `/signin/passkeys` | パスキー認証画面 | 不要 |
| POST | `/signin/passkeys/options` | パスキー認証オプション | 不要 |
| POST | `/signin/passkeys/verify` | パスキー認証の検証・ログイン | 不要 |
| GET | `/passkeys` | 自分のパスキー一覧 | 必須 |
| GET | `/passkeys/register` | パスキー登録画面 | 必須 |
| POST | `/passkeys/register/options` | パスキー登録オプション | 必須 |
| POST | `/passkeys/register/verify` | パスキー登録結果の検証・保存 | 必須 |
| POST | `/signout` | 対象デバイスのログアウト | 有効なCookieがあれば対象を失効 |
| POST | `/sessions/revoke` | 自分の全端末のセッション失効 | 必須 |

- ユーザの特定はセッションから行い、全端末失効の対象ユーザIDをクライアントに指定させない。
- POSTには二重送信Cookie方式のCSRF対策を適用する。画面で発行した`__Host-identity_csrf` Cookieとフォームの`csrf`（JSONの場合は`X-CSRF-Token`ヘッダー）を照合し、不一致・欠落時は`403`で拒否する。Cookieは`Secure`・`HttpOnly`・`SameSite=Lax`・`Path=/`・Domain指定なしとする。
- Signup・ログアウト・全端末失効の成功後は、`303 See Other`で`/signin`へ遷移する。
- パスワードSignin成功後は`303 See Other`で`/`へ遷移する。
- 認証関連の画面・レスポンスは`Cache-Control: no-store`とする。

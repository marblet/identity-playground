# identity-playground

Ktor・Arrow・Kotestを使う認証サンプル。Signup、パスワード／パスキーSignin、パスキー登録・一覧、Signout、全端末セッション失効を実装する。

- 起動: `./gradlew run`
- 登録画面: `http://localhost:8080/signup`
- テスト: `./gradlew test`
- ビルド: `./gradlew build`

Cookieは`Secure`属性付き。localhost以外で利用する場合はHTTPSで公開する。
セッションCookieはDevice Session IDをAES-256-GCMで暗号化する。`IDENTITY_SESSION_KEY`に標準Base64形式の32バイト鍵を設定できる。未設定時は起動時に生成する。
DBはトランザクション対応のインメモリスタブで、再起動すると登録・セッションは消える。`IdentityStore`の実装を置き換えてDBに接続する。

パスキーはログイン後に`/passkeys`から登録する。認証画面は`/signin/passkeys`。
`WEBAUTHN_RP_ID`（既定`localhost`）と`WEBAUTHN_ORIGIN`（既定`http://localhost:8080`）でWebAuthnの利用先を設定する。ポートを変える場合はOriginも合わせる。
公開鍵はES256のみ。ブラウザのパスキー対応と端末のPIN・生体認証などによるユーザ検証が必要。

仕様は[docs/specs.md](docs/specs.md)を参照。アカウントライフサイクル・OIDC連携は要件未定義。

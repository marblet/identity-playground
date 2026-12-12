# identity-playground

Ktor・Arrow・Kotestを使う認証サンプル。Signup、パスワードSignin、Signout、全端末セッション失効を実装する。

- 起動: `./gradlew run`
- 登録画面: `http://localhost:8080/signup`
- テスト: `./gradlew test`
- ビルド: `./gradlew build`

Cookieは`Secure`属性付き。localhost以外で利用する場合はHTTPSで公開する。
セッションCookieはDevice Session IDをAES-256-GCMで暗号化する。`IDENTITY_SESSION_KEY`に標準Base64形式の32バイト鍵を設定できる。未設定時は起動時に生成する。
DBはトランザクション対応のインメモリスタブで、再起動すると登録・セッションは消える。`IdentityStore`の実装を置き換えてDBに接続する。

仕様は[docs/specs.md](docs/specs.md)を参照。パスキー・アカウントライフサイクル・OIDC連携は要件未定義のため対象外。

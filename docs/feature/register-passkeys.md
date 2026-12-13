# パスキーの登録・一覧


## 画面とエンドポイント

| メソッド | パス | 役割 |
| --- | --- | --- |
| GET | `/passkeys` | ログイン中のユーザに登録されたパスキーの一覧 |
| GET | `/passkeys/register` | パスキー登録画面 |
| POST | `/passkeys/register/options` | 登録用のWebAuthnオプションをJSONで返す |
| POST | `/passkeys/register/verify` | 登録結果を検証し、公開鍵を保存する |

- 全エンドポイントでログイン必須。画面の未認証アクセスは`/signin`へ遷移し、POSTの未認証アクセスは`401`で拒否する。
- 登録先・一覧の対象ユーザは有効なセッションから決定する。リクエストのユーザIDは使わない。
- 一覧には登録日時・最終利用日時を表示する。0件の場合は未登録と表示し、登録画面へのリンクを設ける。
- 登録画面には「パスキーを登録」ボタンを置く。ログイン後の`/`から一覧へ移動できるようにする。

## 登録フロー

1. 登録ボタンで`options`を呼び、登録用challengeとオプションを取得する。
2. ブラウザで`navigator.credentials.create()`を実行する。
3. 結果を`verify`にJSONで送信する。登録開始時と同じユーザ・デバイスセッションが現在も有効であることを確認する。
4. WebAuthnの検証後、credential ID・公開鍵・所有ユーザ・署名カウンタ・登録日時を保存する。対応するtransports・バックアップ状態も保持する。
5. 成功時は`200`と遷移先`/passkeys`をJSONで返し、ブラウザで一覧へ移動する。

## 公開鍵と検証

- 許可する公開鍵アルゴリズムは**ES256のみ**（ECDSA / P-256 / SHA-256、COSE alg=`-7`）。オプションに指定し、登録結果の公開鍵でも検証する。
- WebAuthnの`user.id`は内部ユーザUUIDの16バイト表現を使う。ログインIDとは分け、ユーザごとに固定する。
- 同じユーザに複数のパスキーを登録できる。`excludeCredentials`で登録済みのものを除外し、credential IDの重複は保存時も防ぐ。他ユーザの鍵を上書きしない。
- WebAuthnライブラリでchallenge・`type=webauthn.create`・Origin・RP ID・UP/UVフラグ・公開鍵形式を検証する。
- 秘密鍵・生体情報はサーバに送信・保存しない。登録成功で既存セッションを失効・延長しない。
- キャンセル・未対応ブラウザ・検証失敗時は登録せず、登録画面にエラーを表示する。

## WebAuthn共通方針

[パスキーSignin](signin/passkeys-signin.md)でも同じRP設定・challenge管理・ユーザ検証方針を使う。

- ID入力不要の認証に対応するため、登録時は`residentKey=required`とする。認証器の種類は限定せず、同期パスキーも許可する。
- 登録・認証ともに`userVerification=required`とし、端末のPIN・生体認証などによるユーザ検証を必須にする。attestationは`none`とし、認証器の製品証明は要求しない。
- challengeはサーバで32バイトの暗号学的乱数から生成する。有効期限5分・1回限りとし、処理種別と開始元ブラウザに紐付ける。検証時に原子的に消費し、並行送信や成功・失敗後の再利用を防ぐ。
- RP ID・許可Originはサーバ設定で固定し、リクエスト値から決めない。環境変数`WEBAUTHN_RP_ID`・`WEBAUTHN_ORIGIN`で設定する。既定はRP ID=`localhost`・Origin=`http://localhost:8080`。localhost以外はHTTPSを使う。
- POSTのJSONは[共通CSRF対策](README.md)を適用する。画面・JSONレスポンスは`Cache-Control: no-store`とする。

## 参考

- [WebAuthn仕様](https://www.w3.org/TR/webauthn-3/)
- [サーバ側の登録処理](https://developers.google.com/identity/passkeys/developer-guides/server-registration)

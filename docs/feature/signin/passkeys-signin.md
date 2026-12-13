# パスキーSignin


## 画面とエンドポイント

| メソッド | パス | 役割 |
| --- | --- | --- |
| GET | `/signin/passkeys` | パスキー認証画面 |
| POST | `/signin/passkeys/options` | 認証用のWebAuthnオプションをJSONで返す |
| POST | `/signin/passkeys/verify` | 認証結果を検証してログインする |

- ログイン前に利用できる。画面には「パスキーでログイン」ボタンとパスワードSigninへのリンクを置く。
- パスワードSignin画面にもパスキー認証画面へのリンクを置く。
- ID・パスワードは入力させず、ブラウザが提示するパスキーからアカウントを選択する。

## 認証フロー

1. 認証ボタンで`options`を呼び、認証用challengeとオプションを取得する。`allowCredentials`は空配列とする。
2. ブラウザで`navigator.credentials.get()`を実行する。
3. 結果を`verify`にJSONで送信する。開始元ブラウザに紐付くchallengeを検証する。
4. credential IDから登録情報を検索し、`userHandle`が所有ユーザの内部UUIDと一致することを確認する。
5. 登録済みのES256公開鍵で署名を検証する。challenge・`type=webauthn.get`・Origin・RP ID・UP/UVフラグも検証する。
6. 成功時は最終利用日時・署名カウンタ・バックアップ状態を更新し、[ユーザセッション](../session.md)に従ってセッションとCookieを発行する。
7. `200`と遷移先`/`をJSONで返し、ブラウザでログイン後の画面へ移動する。

## 条件・失敗時

- アルゴリズム・RP設定・challenge・ユーザ検証は[登録仕様の共通方針](../register-passkeys.md)に従う。
- ユーザはクライアントから送られたログインIDではなく、検証済みのcredential IDと`userHandle`から決定する。
- 同期パスキーでは署名カウンタが0の場合もあるため、増加しないという理由だけで一律に拒否しない。カウンタの扱いはバックアップ状態とWebAuthnライブラリの検証方針を踏まえる。
- 登録情報の更新とセッション作成は同じトランザクションで行う。失敗時は認証成功として扱わない。
- 未登録の鍵・署名不正・challengeの期限切れ／再利用は認証失敗とし、画面にエラーを表示する。
- キャンセル・未対応ブラウザでは認証せず、再試行またはパスワードSigninを案内する。

## 参考

- [サーバ側の認証処理](https://developers.google.com/identity/passkeys/developer-guides/server-authentication)

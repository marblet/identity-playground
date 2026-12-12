# テスト方針

- Kotestで`domain`と`usecase`のユニットテストを実装する。
- 正常系・想定内の失敗・境界値を検証する。
- `usecase`の外部依存はテスト用の実装に置き換え、DB・外部APIに接続しない。
- `controller`と`infrastructure`のテストは不要。

実行: `./gradlew test`

# アーキテクチャ

DDDとオニオンアーキテクチャで実装する。

| 層 | 責務 |
| --- | --- |
| `domain` | エンティティ・値オブジェクト・ドメインルール |
| `usecase` | ユースケースの実行・ドメインの組み合わせ |
| `infrastructure` | DB・外部APIなどのI/Oとインターフェースの実装 |
| `controller` | HTTPリクエスト・レスポンスとユースケースの接続 |

- 依存は内向きとする。`controller`・`infrastructure` → `usecase` → `domain`。
- 外部との接続に必要なインターフェースは内側の層に定義し、`infrastructure`で実装する。
- `domain`はKtorやDBなどの技術に依存させない。

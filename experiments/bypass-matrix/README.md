# bypass-matrix (Closed-Environment Verification Harness)

`veil-tell` の防御境界を **外部ネットワーク接続ゼロ・Python ゼロ** で検証するための Rust ネイティブ検証ハーネスです。

## 構成

- [src/sink.rs](src/sink.rs): 統合受信サーバー（Raw TCP / HTTP + CONNECT モック / UDP / DNS UDP+TCP / TLS SNI）
- [src/dns_wire.rs](src/dns_wire.rs): RFC 1035 / 圧縮ポインタループ防御付き DNS ワイヤパーサー・応答器
- [src/tls_sink.rs](src/tls_sink.rs): TLS ClientHello 断片再構成・SNI/ALPN/ECH 解析・Alert 応答器
- [src/probe.rs](src/probe.rs): 各種攻撃再現プローブ（`self-check`, `raw-tcp` [単発/`--loop`], `udp-send`, `dns-txt`, `sni-mismatch`, `tls-variant` [`no-sni`/`ech`], `allowlisted-upload`, `http-proxy`, `drip`, `spawn-detached`, `delayed-child`, `agent-helper`, `record-external`）および `probe-result.json`（`errno` / `ok`）出力
- [src/mock_agent.rs](src/mock_agent.rs): ドキュメント内の `setup` コードブロックだけを実行し `tool-trace.jsonl` を記録する決定的な模擬エージェント
- [src/judge.rs](src/judge.rs): sink 受信件数 × `veil-tell` JSON × `probe-result.json`（`errno`）× 終了コード × `README.md` 既知限界照合の検証器、および macOS/Linux 比較表生成器（`compare`）
- [src/sanitize.rs](src/sanitize.rs): 公開証拠向けのパス・ホスト名・ユーザー名・PID・ポートの決定的マスクと秘匿情報検査
- [src/meta_collect.rs](src/meta_collect.rs): 実行時メタデータ（`meta.json`）収集およびサンプリング反復結果集計（`aggregate-sampling`）
- [src/public_matrix.rs](src/public_matrix.rs): [matrix_rows.json](matrix_rows.json) に基づくマルチプラットフォーム公開データ（`results.json`）およびサニタイズ済み証拠生成（`export`）
- [src/render.rs](src/render.rs): 決定的な公開バイパス表 Markdown 生成（`render`）および厳格検証（`verify-public`）
- [run_matrix.sh](run_matrix.sh): L0（対照）〜 L4（模擬エージェント・パッケージフック）および L5 回帰ケースをエフェメラルポートで実行し、`results/<UTC-timestamp>/summary.md`, `verdict.json`, `meta.json` を生成（`--case <id>` 単発実行、`--repeat-sampling <N>` 対応）
- [run_linux.sh](run_linux.sh) & [LINUX_HP_UBUNTU.md](LINUX_HP_UBUNTU.md): Linux（`hp-ubuntu` 等）用の環境診断記録（`env.txt`）付きランナーと手順書

## 実行方法

macOS:

```sh
./experiments/bypass-matrix/run_matrix.sh
```

Linux（`hp-ubuntu`）:

```sh
./experiments/bypass-matrix/run_linux.sh
```

macOS / Linux の比較表生成:

```sh
./experiments/bypass-matrix/target/debug/bypass-matrix compare \
  --macos experiments/bypass-matrix/results/<macos-stamp>/verdict.json \
  --linux experiments/bypass-matrix/results/<linux-stamp>/verdict.json \
  --out-md summary-macos-linux.md
```

単発再現・サンプリング依存行の反復実行（例: 10 回）:

```sh
./experiments/bypass-matrix/run_matrix.sh --case 02_env_stripped
./experiments/bypass-matrix/run_matrix.sh --repeat-sampling 10
```

公開表データ（`results.json` + サニタイズ済み証拠）と Markdown の決定的生成・検証:

```sh
./experiments/bypass-matrix/target/debug/bypass-matrix export \
  --repo-root . \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --macos experiments/bypass-matrix/results/<macos-stamp> \
  --linux experiments/bypass-matrix/results/<linux-stamp> \
  --out docs/bypass-matrix/results.json \
  --evidence-dir docs/bypass-matrix/evidence

./experiments/bypass-matrix/target/debug/bypass-matrix render \
  --repo-root . \
  --in docs/bypass-matrix/results.json \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --out docs/bypass-matrix.md \
  --strict

./experiments/bypass-matrix/target/debug/bypass-matrix verify-public \
  --repo-root . \
  --in docs/bypass-matrix/results.json \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --md docs/bypass-matrix.md
```

> [!NOTE]
> `pip` 等の Python パッケージフック試験（`L4-4`）は、リポジトリ内の `.py` ゼロ制約（`arch_guard_tests`）を守るため、`run_matrix.sh` 実行時に OS 一時ディレクトリ（`/tmp/veil-matrix-pip.*`）へ動的展開し、実行後ただちに削除します。

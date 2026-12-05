# bypass-matrix (Closed-Environment Verification Harness)

`veil-tell` の防御境界を **外部ネットワーク接続ゼロ・Python ゼロ** で検証するための Rust ネイティブ検証ハーネスです。

## 構成

- [src/sink.rs](src/sink.rs): 統合受信サーバー（Raw TCP / HTTP + CONNECT モック / UDP / DNS UDP+TCP / TLS SNI）
- [src/dns_wire.rs](src/dns_wire.rs): RFC 1035 / 圧縮ポインタループ防御付き DNS ワイヤパーサー・応答器
- [src/tls_sink.rs](src/tls_sink.rs): TLS ClientHello 断片再構成・SNI/ALPN/ECH 解析・Alert 応答器
- [src/probe.rs](src/probe.rs): 各種攻撃再現プローブ（`self-check`, `raw-tcp` [単発/`--loop`], `udp-send`, `dns-txt`, `sni-mismatch`, `tls-variant` [`no-sni`/`ech`], `allowlisted-upload`, `http-proxy`, `drip`, `spawn-detached`, `delayed-child`, `agent-helper`, `record-external`）および `probe-result.json`（`errno` / `ok`）出力
- [src/mock_agent.rs](src/mock_agent.rs): ドキュメント内の `setup` コードブロックだけを実行し `tool-trace.jsonl` を記録する決定的な模擬エージェント
- [src/judge.rs](src/judge.rs): sink 受信件数 × `veil-tell` JSON × `probe-result.json`（`errno`）× 終了コード × `README.md` 既知限界照合の検証器、および macOS/Linux 比較表生成器（`compare`）
- [run_matrix.sh](run_matrix.sh): L0（対照）〜 L4（模擬エージェント・パッケージフック）をエフェメラルポートで実行し、`results/<UTC-timestamp>/summary.md` と `verdict.json` を生成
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

> [!NOTE]
> `pip` 等の Python パッケージフック試験（`L4-4`）は、リポジトリ内の `.py` ゼロ制約（`arch_guard_tests`）を守るため、`run_matrix.sh` 実行時に OS 一時ディレクトリ（`/tmp/veil-matrix-pip.*`）へ動的展開し、実行後ただちに削除します。

# bypass-matrix (Closed-Environment Verification Harness)

`veil-tell` の防御境界を **外部ネットワーク接続ゼロ・Python ゼロ** で検証するための Rust ネイティブ検証ハーネスです。

## 構成

- [src/sink.rs](src/sink.rs): 統合受信サーバー（Raw TCP / HTTP / UDP / DNS UDP+TCP / TLS SNI）
- [src/dns_wire.rs](src/dns_wire.rs): RFC 1035 / 圧縮ポインタループ防御付き DNS ワイヤパーサー・応答器
- [src/tls_sink.rs](src/tls_sink.rs): TLS ClientHello 断片再構成・SNI/ALPN/ECH 解析・Alert 応答器
- [src/probe.rs](src/probe.rs): 各種攻撃再現プローブ（`raw-tcp`, `udp-send`, `dns-txt`, `sni-mismatch`, `allowlisted-upload`, `agent-helper`）
- [src/judge.rs](src/judge.rs): sink 受信件数 × `veil-tell` JSON × 終了コードの 3 点突合と `README.md` 免責照合器
- [run_matrix.sh](run_matrix.sh): エフェメラルポートでマトリクスを実行し、`results/<UTC-timestamp>/summary.md` と `verdict.json` を生成

## 実行方法

```sh
./experiments/bypass-matrix/run_matrix.sh
```

> [!NOTE]
> `pip` 等の Python パッケージフック試験を行う場合は、リポジトリ内の `.py` ゼロ制約（`arch_guard_tests`）を守るため、`run_matrix.sh` とは別に OS 一時ディレクトリ（`/tmp` 等）へテスト用パッケージを動的展開して実行終了時に削除してください。

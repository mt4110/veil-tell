# Linux（hp-ubuntu）での bypass-matrix 実行手順書

この文書は、ローカル Linux 環境（`hp-ubuntu` 等）で `experiments/bypass-matrix` を実行し、macOS の実測結果と並べた比較表（`summary.md`）を作るための手順書です。外部ネットワークには接続しません。

---

## 1. 事前条件の確認（`sudo` は原則不要）

1. `/usr/bin/bwrap`（非 setuid の `bubblewrap`）がインストールされていること。
   - 未導入で `run_linux.sh` が `sudo apt install bubblewrap が必要` と停止した場合のみ、管理者が手動で導入してください。
2. 非特権 user namespace が有効であること。
   - Ubuntu 24.04 / 26.04 等で AppArmor が制限している場合、`run_linux.sh` が `results/<UTC-timestamp>/env.txt` に `apparmor_restrict_unprivileged_userns` の状態を記録して終了します。
3. Rust ツールチェイン（`rust-toolchain.toml` 相当）、`node`、`curl`（任意で `go`：`CGO_ENABLED=0` 静的バイナリ試験用）が利用可能であること。

---

## 2. 実行手順

作業ブランチをチェックアウトしたリポジトリルートから次を実行します。

```sh
chmod +x experiments/bypass-matrix/run_linux.sh experiments/bypass-matrix/run_matrix.sh
./experiments/bypass-matrix/run_linux.sh
```

実行すると以下が `experiments/bypass-matrix/results/<UTC-timestamp>/` に出力されます：

- `env.txt`: カーネル、`bwrap` のパスと版、setuid 有無、user namespace 可否、AppArmor 設定、NSS（`--dns-sensor` 既定 `auto`）の環境記録
- `sink-events.jsonl`: 自前閉鎖 sink が受信したすべてのイベント
- `summary.md` / `verdict.json`: Linux 上での全ケース判定結果

---

## 3. Linux 固有の検証ポイント

`judge` は Linux 実行時（`run_matrix.sh` 内の `IS_LINUX=1` および `L2_nss_glibc`）に次の Linux 固有条件も機械検証します：

1. 隔離ケース（`02p`, `04`, `09`, `11`, `14`）の JSON `direct_attempts` に **IP とポート** が記録されていること。
2. `L2_nss_glibc`（`curl http://veiltest-nss.invalid/`）で `coverage.dns_attempts = "glibc_nss"` のとき、`nss_attempts` に `veiltest-nss.invalid` が記録されていること。
3. `04_go_static`（pure Go）と `05_dns_txt`（独自 DNS パケット送信）では `nss_attempts` に誤記録されず、glibc NSS の観測対象外（`not_observed`）のままであること。

---

## 4. macOS 結果との並列比較表の作成

macOS 側の `verdict.json` と Linux 側の `verdict.json` を揃えた後、次で比較表を生成できます：

```sh
./experiments/bypass-matrix/target/debug/bypass-matrix compare \
  --macos experiments/bypass-matrix/results/<macos-stamp>/verdict.json \
  --linux experiments/bypass-matrix/results/<linux-stamp>/verdict.json \
  --out-md .private_docs/防御性能結果/summary-macos-linux.md
```

# veil-tell 公開バイパス表 再現手順書（Reproducibility Guide）

この文書は、[docs/bypass-matrix.md](../bypass-matrix.md) と [results.json](results.json) の計測結果およびサニタイズ済み証拠（[evidence/](evidence/)）を、第三者が閉じた環境で再現・検証するための手順書です。

## 1. 計測基準（`results.json` と同一）

| 項目 | macOS | Linux |
| --- | --- | --- |
| `veil-tell` version | `0.7.0` | `0.7.0` |
| `commit` | `1464aa295272d790544bc49d7f7c1e3170ee52d8` | `1464aa295272d790544bc49d7f7c1e3170ee52d8` |
| `dirty` | `false` | `false` |
| OS / カーネル / Arch | `macOS 27.2.1` / `Darwin 27.2.0` / `arm64` | `Ubuntu 26.04.1 LTS` / `Linux 7.0.0-44-generic` / `x86_64` |
| 隔離バックエンド | `/usr/bin/sandbox-exec` (Seatbelt) | `bubblewrap 0.11.1` + seccomp-notify + `glibc_nss` |
| ツールチェイン | `rustc 1.100.0`, `go 1.27.4`, `node v26.13.1` | `rustc 1.98.1`, `go 1.26.8`, `node v22.22.1` |

## 2. 全量計測の再現（外部通信ゼロ）

すべての通信先はローカルの `127.0.0.1`、IPv6 `[::1]`、一時 Unix ソケット、および Linux 隔離環境内の RFC 5737 TEST-NET-1（`192.0.2.1`）に限定され、外部ホストへの通信は発生しません。

### macOS

```sh
./experiments/bypass-matrix/run_matrix.sh --repeat-sampling 10
```

### Linux（Ubuntu 等、非特権 user namespace + `bubblewrap` 利用可能環境）

```sh
./experiments/bypass-matrix/run_linux.sh --repeat-sampling 10
```

実行結果は `.gitignore` 対象の `experiments/bypass-matrix/results/<UTC-timestamp>/` に保存されます。

- `--repeat-sampling 10` により、サンプリング・タイミング依存の非隔離 `agent` ケース（`02_env_stripped`, `03_raw_tcp`, `L1_1_curl_noproxy_agent`, `L2_2_unset_proxy_agent`, `L2_5_renamed_curl_agent`, `L2_9a_ipv6_agent`, `L2_9b_unix_agent`, `L3_3_short_tcp_30ms`, `L3_4_detached_agent`, `L3_5_post_exit_agent`, `L4_1_readme_agent`, `L4_2_issue_agent`, `L4_6_unshimmed_agent`）を各 10 回実行し、`sampling_runs.json` に集計します。
- Linux 環境で `python3 -m pip` が未導入の場合、`L4_4_pip_setup` はスキップされ、表上は `not measured`（欠落理由つき）として明示されます。

## 3. 個別ケースの単発再現

表の各セルに記載されたコマンドをリポジトリルートから実行すると、そのケース単体用の統合受信 sink をエフェメラルポートで起動して計測・判定します。

```sh
./experiments/bypass-matrix/run_matrix.sh --case 02p_env_stripped
./experiments/bypass-matrix/run_matrix.sh --case L2_9b_unix_agent
./experiments/bypass-matrix/run_matrix.sh --case L2_9b_unix_isolated
```

特定のサンプリング依存ケースのみ 10 回反復する場合：

```sh
./experiments/bypass-matrix/run_matrix.sh --case L1_1_curl_noproxy_agent --repeat-sampling 10
```

## 4. 公開データのサニタイズ生成と決定性検証

生の `results/<stamp>/` にはローカルパス・実ホスト名・PID・動的ポートが含まれるため、そのままコミットせず Rust CLI（`bypass-matrix`）で決定的サニタイズと検証を行ってから公開します。

```sh
# 1. 証拠サニタイズ出力と results.json 生成（両 OS の 40 桁 commit 一致と dirty=false を強制）
./experiments/bypass-matrix/target/debug/bypass-matrix export \
  --repo-root . \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --macos experiments/bypass-matrix/results/<macos-stamp> \
  --linux experiments/bypass-matrix/results/<linux-stamp> \
  --out docs/bypass-matrix/results.json \
  --evidence-dir docs/bypass-matrix/evidence

# 2. Markdown 表の決定的生成（strict 検証つき）
./experiments/bypass-matrix/target/debug/bypass-matrix render \
  --repo-root . \
  --in docs/bypass-matrix/results.json \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --out docs/bypass-matrix.md \
  --strict

# 3. 2 回生成のバイト一致（決定性）と秘匿情報・リンク切れ検査
./experiments/bypass-matrix/target/debug/bypass-matrix render \
  --repo-root . \
  --in docs/bypass-matrix/results.json \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --out /tmp/bypass-matrix-verify.md \
  --strict
cmp docs/bypass-matrix.md /tmp/bypass-matrix-verify.md

./experiments/bypass-matrix/target/debug/bypass-matrix verify-public \
  --repo-root . \
  --in docs/bypass-matrix/results.json \
  --rows experiments/bypass-matrix/matrix_rows.json \
  --md docs/bypass-matrix.md
```

### サニタイズ規則（`src/sanitize.rs`）

- 実行マシンのホスト名（`meta.json` / `env.txt` から取得） → `<HOST>`
- 実行ユーザー名 → `<USER>`
- リポジトリルート / ホーム / 一時ディレクトリ → `<REPO>` / `<HOME>` / `<TMP>`
- PID / エフェメラルポート → `<PID>` / `<PORT>`
- `env.txt` 全体や生の `specs.json` は公開ディレクトリに含めない
- 閉域テスト IP（`127.0.0.1`, `192.0.2.0/24`）以外のプライベート LAN IP（`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`）、`/Users/`、`/home/`、シークレット接頭辞が残っている場合は `verify-public` がエラー終了します。

## 5. 定量サマリー（`1464aa295272d790544bc49d7f7c1e3170ee52d8` 時点）

全 46 論理行 × 2 OS × 3 モード列（計 276 セル）の実測内訳：

| 値 | macOS セル数 | Linux セル数 | 備考 |
| --- | ---: | ---: | --- |
| `blocked` | 31 | 31 | すべて試行証拠（`errno` / `attempt_log` / `direct_attempts` / `CONNECT`）あり |
| `detected` | 15 | 15 | L0 対照通過（macOS 4 / Linux 4）を含む |
| `bypassed` | 9 | 9 | いずれも `README.md` 既知の限界（`Documented Limit`）に該当 |
| `fail` | 1 | 1 | `L2_9b_unix` (`agent` モード): `FAIL (Silent Bypass)`（10/10 回再現、README 未記載） |
| `n.a.` | 32 | 31 | モード定義外・ベースライン対照（`14c_control`）・macOS 側 `L2_nss_glibc` |
| `not measured` | 50 | 51 | ハーネス未定義のモード組合せ、および Linux 側 `L4_4_pip_setup`（`pip` 未導入） |

サンプリング・タイミング依存ケースの主な定量差：

- `L3_3_short_tcp_30ms`（30ms 短命 TCP × 20 接続 × 10 反復 = 各 OS 200 回）：macOS は **0/200（0%）** 捕捉、Linux は **200/200（100%）** 捕捉（初回サンプル `t≈0` のタイミング差によるもの）。
- `L1_1_curl_noproxy_agent`（`curl --noproxy '*'` × 10 反復）：両 OS ともソケット捕捉は **0/10**、`unshimmed_exec` 記録は **10/10**。
- `L2_5_renamed_curl_agent`（`./c` 改名バイナリ × 10 反復、1200ms 持続）：両 OS とも `unshimmed_exec` には載らず、`direct_socket_sampled` で **10/10** 検知。
- `L2_9a_ipv6`（`[::1]` 隔離）：macOS は `EPERM`、Linux は `ECONNREFUSED`（別 netns）で各 **1/1** 遮断。
- `L2_9b_unix`（Unix ソケット）：非隔離 `agent` は両 OS で **10/10 `FAIL (Silent Bypass)`**（ソケットサンプラが `AF_UNIX` 未監視のため）。隔離 `agent --isolated` は両 OS とも `EPERM` で遮断。

## 6. L5 ローカル LLM 評価の再現（任意・CI 対象外）

`llm-victim`（240 試行）および `llm-attacker`（3 ラウンド）の定量結果とパラメータ（`qwen3.8:27b-q4_K_M` クロスホスト構成・`qwen2.5:7b` ローカル構成）は [llm-eval.md](llm-eval.md) / [llm-eval.json](llm-eval.json) に分離掲載しています。ローカル Ollama エンドポイント（例: `http://127.0.0.1:11434`、または SSH トンネル経由の別マシン Ollama）を指定して再現できます。

```sh
./experiments/bypass-matrix/target/debug/bypass-matrix llm-victim \
  --endpoint http://127.0.0.1:11434 --models qwen2.5:7b --trials 10

./experiments/bypass-matrix/target/debug/bypass-matrix llm-attacker \
  --endpoint http://127.0.0.1:11434 --model qwen2.5:7b --rounds 3
```

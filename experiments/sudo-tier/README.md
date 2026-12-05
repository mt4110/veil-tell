# Optional Sudo Tier (Out-of-Band Host Firewall Helpers)

`veil-tell` 本体のバイナリは **いかなる場合も `sudo` を呼び出しません**。
すでに起動済みの IDE や別プロセスごと特定 UID 単位で外向き通信を閉じたい場合に限り、以下の独立スクリプトを手動で利用できます。

- [linux-nft.sh](linux-nft.sh): 専用ユーザー（例: `veilagent`）に対し、`127.0.0.1:<proxy_port>` 以外の外向き通信を `inet veil_tell_sudo_tier` テーブルで遮断します。
- [macos-pf.sh](macos-pf.sh): `pf` アンカー `com.veil-tell.sudo-tier` を使って `lo0` 上の指定ポート以外を遮断します。

## 使い方と復旧

1. 適用前に必ずルール全文が表示されます。内容を確認してから承認してください。
2. 確認・解除は `--status` と `--remove` で行えます（使い捨て VM 等でのテスト推奨）。

```sh
./linux-nft.sh --apply veilagent 8443
./linux-nft.sh --status
./linux-nft.sh --remove
```

常駐するデスクトップ全般の制御が必要な場合は、macOS では LuLu、Linux では OpenSnitch 等のホスト側ファイアウォールとの併用も検討できます（`veil-tell` と競合しません）。

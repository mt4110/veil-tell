# Changelog

## 0.7.0

- Publish a reproducible closed-environment bypass matrix (`docs/bypass-matrix.md`, `docs/bypass-matrix/results.json`, sanitized `docs/bypass-matrix/evidence/`, `docs/bypass-matrix/REPRODUCE.md`, and separate local LLM evaluation `docs/bypass-matrix/llm-eval.md`) measured on both macOS and Linux at the same commit (`L0`–`L4` + `L5_reg` plus `L1-1`/`L2-2`/`L2-5`/`L2-9` IPv6/Unix scenarios, `N=10` repeat aggregation for sampling-dependent `agent` rows, deterministic `export`/`render`/`verify-public` Rust subcommands, and `.github/workflows/bypass-matrix-check.yml` drift check), and document `AF_UNIX` as outside non-isolated `agent` socket sampling.
- Record `L2_9b_unix` (Unix domain socket exfiltration) explicitly in the published matrix as `FAIL (Silent Bypass)` across 2 cells (macOS/Linux non-isolated `agent`) and `blocked` under `--isolated`.
- Remove the `cargo build` fallback from `action.yml`; install and execute only prebuilt GitHub Release binaries verified against `SHA256SUMS`, `cosign verify-blob` keyless OIDC signatures, and `veil-tell --version` (and attach per-archive `.sigstore.json` bundles and checksums directly to GitHub Releases in `.github/workflows/release-build.yml`, verified offline via `tests/action_verify.sh`).
- Surface `not_observed` / `sampled` coverage and proxy fallbacks (`backend_fallback`) in `veil-tell log`, `agent` stderr output, and `veil-tell summary`.
- Add `--strict-coverage` to `observe`, `restrict`, and `agent` to fail with exit `125` before launching a child when direct-attempt coverage cannot be observed.
- Inspect CONNECT hostnames before DNS resolution / upstream forwarding (`hostname_guard`) to flag `suspicious_name`, and add `--no-resolve-suspicious` (enabled by default in `ci`) to reject before resolution.
- Support `direction = "download"` on policy allow rules to detect/cut abnormal outbound uploads (`direction_anomaly`, exit `22`), and inspect TLS ClientHello SNI without decryption to flag or reject (`restrict`, `ci`, `--deny-sni-mismatch`) mismatched SNI (`sni_mismatch`).
- Add execution-scoped 250 ms descendant process and socket sampling in non-isolated `agent` mode (`coverage.direct_attempt_destinations = "sampled"`, `sampled_observations` for `proxy_env_missing` / `unshimmed_exec` / `direct_sockets`) and opt-in `agent --shim-runtimes`.
- Add `agent --isolated` with `--agent-profile codex|claude|cursor|antigravity` (plus user config profiles under `XDG_CONFIG_HOME`), `--policy` / `--emit-policy` support, PTY bridge (`pty_bridge`) preserving Linux `--new-session` TIOCSTI isolation for TUI agents, and strict exit `125` on isolation setup failure.
- Update `README.md`, `README_EN.md`, and `docs/roadmap-to-1.0.md` references from removed Python test scripts to the current Rust suites under `examples/` and layered paths under `src/`.
- Add a zero-Python Rust closed-environment verification harness under `experiments/bypass-matrix/` (multi-protocol sink with RFC 1035 DNS wire parser and TLS ClientHello SNI/ALPN/ECH inspector, probes with `probe-result.json` errno reporting, `prestart` long-lived process helper, deterministic `mock-agent`, L0–L4 matrix across 41 macOS scenarios, `run_linux.sh` with `env.txt` diagnostics, and `compare` table generator) and optional out-of-band firewall helpers under `experiments/sudo-tier/` (`linux-nft.sh` and `macos-pf.sh`).
- Fix `descendants` `proxy_env_missing` false positives in non-isolated `agent` mode by requiring two consecutive missing samples, validating against session-known proxy ports (including dynamic shim collector ports via `VEIL_TELL_AGENT_PORTS_DIR` and Linux isolated netns), and treating macOS SIP/Hardened Runtime masked `KERN_PROCARGS2` environments as `env_unreadable` rather than missing.
- Integrate Linux glibc NSS hostname lookup observation (`--dns-sensor off|auto|required`, default `auto`): bind a built-in `libnss_hesiod.so.2` and custom `/etc/nsswitch.conf` (`hosts: hesiod`) in bubblewrap without privileges or `LD_LIBRARY_PATH` (works under `env -i`), record lookups into `Report.nss_attempts` (`coverage.dns_attempts = "glibc_nss"`, keeping `attempted` and `baseline` v1 compatibility) with immediate local `NOTFOUND` replies and bounds enforcement (253B / 1,024 distinct / 16,384 attempts -> `incomplete_capture`, exit `125`), and surface NSS findings in `log` and `summary` while documenting non-NSS paths (pure Go `CGO_ENABLED=0` / static binaries) as outside `nss_attempts`.

## 0.6.0

- Launch an interactive agent with `agent -- COMMAND` to observe its environment-proxied HTTPS connections. Run supported shell commands through local shims with `agent-env`. Review redacted per-command session history with `log`, including new destinations, blocked attempts, forwarded bytes and inferred attribution.
- Route supported Node.js fetch and HTTPS clients through the local proxy on both backends. Group human-readable CONNECT rows, explain denied destinations, and accept `version` as an alias for `--version`.
- Recognize possible fake-IP resolvers and support an explicit opt-in. Honor HTTP upstream proxies and count established upstream tunnels toward baseline volume limits. JSON v1 adds optional `resolver_hint`, `via_upstream_proxy`, and manager/phase attribution.
- On Linux, isolated shims open redirected regular-file stdin on a read-only mount and restore the file position at exit. This requires a named input file.
- Linux shorthand starts the system bubblewrap sandbox once on a successful run. A filtered pre-exec signal guards against replaying the command during fallback.
- On Linux, optional seccomp notification support reports `direct_attempts` and coverage values `ip_port` or `incomplete`. This is stage A only. Native DNS question names and macOS direct socket destinations remain unobserved.
- Opt into dedicated persistent manager caches. On temporary-home failures, scan up to 1 MiB of manager logs and preserve recognized error codes, explanations and npm syscall names.
- Shrink the release executables on all three targets. First launch of a freshly installed executable on macOS still exceeds the 40 ms shorthand and 50 ms replacement-shim targets.
- Add Linux aarch64 release packaging and artifact attestation, plus CodeQL and a Scorecard workflow with result publication disabled.

## 0.5.2

- Support an opt-in workspace home for install-time downloads that must survive isolation.
- Run cached Corepack pnpm shims and home-installed pnpm toolchains in isolation. Distinguish launcher failures from store configuration errors.
- Save a reviewable candidate when CI finds a new destination against the project baseline, so `veil-tell accept` can update that baseline after review.
- Keep npm lifecycle attribution enabled when `NPM_CONFIG_PREFIX` only sets a prefix.

## 0.5.1

- Require an effective project-local pnpm store before running isolated dependency operations. Reject missing or incompatible settings with exit 125 before touching `node_modules`.

## 0.5.0

- Guide macOS users of pnpm 12.4.x toward a tested version with upstream sandbox-safe TLS verification. Exercise npm, three pnpm majors, both Yarn variants, and Bun.
- Enforce recorded new lookup attempts in shorthand CI, omit empty human-facing DNS notices, and fail incomplete DNS capture at its recording limits.
- Return 21 for outbound volume anomalies in explicit baseline observation. Preserve 22 when an enforced limit cuts a tunnel.
- Show CONNECT, DNS and volume findings in one Action summary, including inferred attribution, lockfile evidence, and observed counts against limits.

## 0.4.0

- Compare dependency installs with a stable, project-level baseline. Missing destinations are informational.
- In isolation, record covered Node.js lookup attempts. npm, pnpm and Yarn lifecycle evidence is reported as inferred.
- Measure outbound bytes and connections in CONNECT tunnels. A new destination or lookup attempt can fail CI with exit 21. A tunnel cut for exceeding its volume limit fails with exit 22.
- Add pnpm, Yarn Berry and Classic, Bun and Cargo baseline keys and lockfile summaries.
- Add `--json`, opt-in baseline saving for other commands, and a preview of legacy baseline cleanup.
- Verify GitHub Artifact Attestations before running the released binary in the composite Action. Include new CONNECT destinations, DNS attempts and volume anomalies in the job summary.

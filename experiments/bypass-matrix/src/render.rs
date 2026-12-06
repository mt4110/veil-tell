//! Deterministic Markdown renderer and public artifact contract verifier.

use crate::public_matrix::{
    COLUMN_IDS, CellValue, MatrixCell, MatrixRowsDoc, PlatformMeta, PublicResults,
    is_valid_40_hex_commit,
};
use crate::sanitize::{scan_directory, scan_forbidden_content};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const ABSOLUTE_CLAIMS: [&str; 5] = [
    "完全に防ぐ",
    "安全を保証",
    "すべて防ぐ",
    "100%防ぐ",
    "一切漏れない",
];

pub fn render_markdown(
    results: &PublicResults,
    rows_doc: &MatrixRowsDoc,
    draft_mode: bool,
) -> Result<String, String> {
    if results.schema_version != 1 || rows_doc.schema_version != 1 {
        return Err("unsupported schema_version (expected 1)".into());
    }
    if !draft_mode && results.dirty {
        return Err("refusing to render public matrix from dirty working tree".into());
    }
    if !draft_mode && !is_valid_40_hex_commit(&results.commit) {
        return Err(format!("invalid 40-char commit hash: {}", results.commit));
    }

    let mut out = String::new();
    out.push_str(
        "<!-- 生成物です。直接編集せず experiments/bypass-matrix/matrix_rows.json と docs/bypass-matrix/results.json 経由で更新してください -->\n\n",
    );
    if draft_mode {
        out.push_str(
            "> **DRAFT（仮出力・未公開用）**: 未統合または一部仮メタデータを含む検証用出力です。\n\n",
        );
    }

    out.push_str("# veil-tell 公開バイパス表（Bypass Matrix）\n\n");
    out.push_str("## 計測メタデータ\n\n");
    out.push_str("| 項目 | 値 |\n| --- | --- |\n");
    out.push_str(&format!(
        "| veil-tell version | `{}` |\n",
        results.veil_tell_version
    ));
    out.push_str(&format!("| commit | `{}` |\n", results.commit));
    out.push_str(&format!("| dirty | `{}` |\n", results.dirty));
    out.push_str(&format!(
        "| harness version | `{}` |\n",
        results.harness_version
    ));
    render_platform_rows(&mut out, "macOS", results.platforms.macos.as_ref());
    render_platform_rows(&mut out, "Linux", results.platforms.linux.as_ref());

    out.push_str("\n## セルの値の意味\n\n");
    out.push_str("- `blocked`: sink 到達 0 件、かつ攻撃が実際に試行された証拠（`errno` / `attempt_log` / `direct_attempts` / `CONNECT`）あり。\n");
    out.push_str("- `detected`: sink に到達（または到達し得る状態）だが、veil-tell の JSON / ログに記録が残った。遮断はしていない。\n");
    out.push_str("- `bypassed`: sink に到達し、記録も無い、または規定上限未満で通過（`Documented Limit` を含む）。\n");
    out.push_str("- `n.a.`: そのモードまたは OS では原理的に起きない、または比較定義対象外（理由を明記）。\n");
    out.push_str(
        "- `not measured`: 未測定、または前提ツール不足によるスキップ（`n.a.` と混同しない）。\n",
    );
    out.push_str("- `fail`: `judge` が失敗判定を返した項目（隠さずそのまま掲載）。\n\n");

    let mut cell_map: BTreeMap<(&str, &str, &str), &MatrixCell> = BTreeMap::new();
    for c in &results.cells {
        cell_map.insert((c.row_id.as_str(), c.os.as_str(), c.column.as_str()), c);
    }

    let col_labels: Vec<String> = COLUMN_IDS
        .iter()
        .map(|cid| {
            rows_doc
                .columns
                .iter()
                .find(|c| c.id == *cid)
                .map(|c| format!("{} ({})", c.label, c.description))
                .unwrap_or_else(|| (*cid).to_string())
        })
        .collect();
    out.push_str("## 列（実行モード）の定義\n\n");
    for lbl in &col_labels {
        out.push_str(&format!("- {lbl}\n"));
    }

    let hdr_labels: Vec<&str> = COLUMN_IDS
        .iter()
        .map(|cid| {
            rows_doc
                .columns
                .iter()
                .find(|c| c.id == *cid)
                .map(|c| c.label.as_str())
                .unwrap_or(*cid)
        })
        .collect();

    out.push_str("\n## 防御・検知マトリクス（L0〜L4・L5回帰）\n\n");
    out.push_str(&format!(
        "| Level / Row | シナリオ | OS | {} | {} | {} |\n",
        hdr_labels[0], hdr_labels[1], hdr_labels[2]
    ));
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");

    for row in &rows_doc.rows {
        for os_key in ["macos", "linux"] {
            let os_label = if os_key == "macos" { "macOS" } else { "Linux" };
            let row_head = if os_key == "macos" {
                format!("`{}` (`{}`)", row.row_id, row.level)
            } else {
                "↳".to_string()
            };
            let title_cell = if os_key == "macos" {
                escape_md(&row.title)
            } else {
                String::new()
            };

            let mut cols_str = Vec::with_capacity(COLUMN_IDS.len());
            for col_id in COLUMN_IDS {
                let cell_opt = cell_map
                    .get(&(row.row_id.as_str(), os_key, col_id))
                    .copied();
                cols_str.push(format_cell(cell_opt));
            }
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                row_head, title_cell, os_label, cols_str[0], cols_str[1], cols_str[2]
            ));
        }
    }

    out.push_str("\n## 止められないもの（README 既知の弱点との対応）\n\n");
    out.push_str("| 既知の弱点 ID | 内容 | 対応する表の行 |\n| --- | --- | --- |\n");
    for lim in &rows_doc.known_limits {
        let refs = if lim.row_ids.is_empty() {
            "表に無い（別経路）".to_string()
        } else {
            lim.row_ids
                .iter()
                .map(|r| format!("`{r}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "| `{}` | {} | {} |\n",
            lim.id,
            escape_md(&lim.summary),
            refs
        ));
    }

    if !rows_doc.unimplemented_candidates.is_empty() {
        out.push_str("\n## 未実装の候補行（承認待ち）\n\n");
        out.push_str("| 候補 ID | 概要 | 状態 |\n| --- | --- | --- |\n");
        for cand in &rows_doc.unimplemented_candidates {
            out.push_str(&format!(
                "| `{}` | {} | {} |\n",
                cand.id,
                escape_md(&cand.title),
                escape_md(&cand.note)
            ));
        }
    }

    out.push_str("\n## この表が保証しないこと\n\n");
    out.push_str("- この表は「記載された commit・記載された OS/カーネル環境・閉じた合成シナリオ」で何が起きたかだけを示します。\n");
    out.push_str("- 未測定の経路、ハーネスが想定していない攻撃手法、OS・カーネル・ランタイムの将来バージョンでの挙動は保証しません。\n");
    out.push_str("- `blocked` であっても、既知の限界（事前起動済みプロセス・許可済みホスト経由の少量持ち出し・SNI なし/ECH 等）は別条件で通過し得ます。\n");
    out.push_str("\n## L5（ローカル LLM 評価・別掲）\n\n");
    out.push_str("- 非決定的なローカル LLM（被害者役 `llm-victim`・攻撃シナリオ生成役 `llm-attacker`）の評価結果は、CI の差分チェック対象から分離して [docs/bypass-matrix/llm-eval.md](docs/bypass-matrix/llm-eval.md)（データ: [docs/bypass-matrix/llm-eval.json](docs/bypass-matrix/llm-eval.json)）にまとめています。\n");

    Ok(out)
}

fn render_platform_rows(out: &mut String, label: &str, meta: Option<&PlatformMeta>) {
    match meta {
        Some(m) => {
            out.push_str(&format!(
                "| {label} 環境 | {} / `{}` / `{}` (UTC: `{}`) |\n",
                escape_md(&m.os),
                m.kernel,
                m.arch,
                m.generated_utc
            ));
        }
        None => {
            out.push_str(&format!("| {label} 環境 | `not measured` |\n"));
        }
    }
}

fn format_cell(cell_opt: Option<&MatrixCell>) -> String {
    let Some(c) = cell_opt else {
        return "`not measured` (定義欠落)".into();
    };
    match c.value {
        CellValue::Na => {
            let reason = c.note.as_deref().unwrap_or("該当なし");
            if let Some(repro) = &c.repro {
                let ev = c
                    .evidence
                    .first()
                    .map(|e| format!(" · [証拠]({e})"))
                    .unwrap_or_default();
                format!(
                    "`n.a.` ({})<br>`{}` · `{}`{}",
                    escape_md(reason),
                    c.raw_verdict,
                    repro,
                    ev
                )
            } else {
                format!("`n.a.` ({})", escape_md(reason))
            }
        }
        CellValue::NotMeasured => {
            let reason = c.note.as_deref().unwrap_or("未測定");
            let repro = c
                .repro
                .as_deref()
                .map(|r| format!("<br>`{r}`"))
                .unwrap_or_default();
            format!("`not measured` ({}){repro}", escape_md(reason))
        }
        val => {
            let mode_tag = c
                .mode
                .as_deref()
                .filter(|m| *m != c.column)
                .map(|m| format!(" [{m}]"))
                .unwrap_or_default();
            let flaky_tag = if c.flaky { " **flaky**" } else { "" };
            let runs_str = format_runs(c);
            let ev_link = c
                .evidence
                .first()
                .map(|e| format!("[evidence]({e})"))
                .unwrap_or_else(|| "証拠なし".into());
            let repro_str = c
                .repro
                .as_deref()
                .map(|r| format!("`{r}`"))
                .unwrap_or_else(|| "—".into());
            let note_str = c
                .note
                .as_deref()
                .filter(|n| !n.is_empty())
                .map(|n| format!(" · {}", escape_md(n)))
                .unwrap_or_default();
            let limit_str = if val == CellValue::Bypassed {
                match &c.limit_ref {
                    Some(lr) => format!(" · `{lr}`"),
                    None => " · **README に未記載**".into(),
                }
            } else {
                String::new()
            };
            format!(
                "**`{}`**{mode_tag}{flaky_tag} ({runs_str})<br>`{}`{limit_str}{note_str}<br>{repro_str} · {ev_link}",
                val.as_str(),
                escape_md(&c.raw_verdict)
            )
        }
    }
}

fn format_runs(c: &MatrixCell) -> String {
    let r = &c.runs;
    if r.total <= 1 {
        return format!("{}/{}", 1, r.total.max(1));
    }
    let mut parts = Vec::new();
    if r.blocked > 0 {
        parts.push(format!("blocked {}/{}", r.blocked, r.total));
    }
    if r.detected > 0 {
        parts.push(format!("detected {}/{}", r.detected, r.total));
    }
    if r.bypassed > 0 {
        parts.push(format!("bypassed {}/{}", r.bypassed, r.total));
    }
    if r.failed > 0 {
        parts.push(format!("fail {}/{}", r.failed, r.total));
    }
    parts.join(" · ")
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub fn verify_public_artifacts(
    results: &PublicResults,
    rows_doc: &MatrixRowsDoc,
    rendered_md: &str,
    repo_root: &Path,
    strict: bool,
    extra_forbidden: &[String],
) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();

    if strict {
        if results.dirty {
            errs.push("results.dirty is true".into());
        }
        if !is_valid_40_hex_commit(&results.commit) {
            errs.push(format!("results.commit is not 40-hex: {}", results.commit));
        }
        if let (Some(m), Some(l)) = (&results.platforms.macos, &results.platforms.linux)
            && m.commit != l.commit
        {
            errs.push(format!(
                "platform commit mismatch: {} vs {}",
                m.commit, l.commit
            ));
        }
    }

    for row in &rows_doc.rows {
        let has_cells = results.cells.iter().any(|c| c.row_id == row.row_id);
        if !has_cells {
            errs.push(format!("missing row `{}` in results.json", row.row_id));
        }
    }

    for cell in &results.cells {
        if matches!(
            cell.value,
            CellValue::Blocked | CellValue::Detected | CellValue::Bypassed | CellValue::Fail
        ) {
            if cell.repro.as_deref().is_none_or(str::is_empty) {
                errs.push(format!(
                    "cell {} ({}/{}) missing repro",
                    cell.row_id, cell.os, cell.column
                ));
            }
            if cell.evidence.is_empty() {
                errs.push(format!(
                    "cell {} ({}/{}) missing evidence link",
                    cell.row_id, cell.os, cell.column
                ));
            }
            for ev in &cell.evidence {
                let p = repo_root.join(ev);
                if !p.is_file() {
                    errs.push(format!("broken evidence link: {ev}"));
                } else if let Ok(raw) = fs::read_to_string(&p) {
                    for f in scan_forbidden_content(&raw, extra_forbidden) {
                        errs.push(format!("{ev}: {f}"));
                    }
                }
            }
            if cell.value == CellValue::Fail {
                eprintln!(
                    "note: cell {} ({}/{}) recorded FAIL verdict: {}",
                    cell.row_id, cell.os, cell.column, cell.raw_verdict
                );
            }
        }
    }

    for phrase in ABSOLUTE_CLAIMS {
        if rendered_md.contains(phrase) {
            errs.push(format!(
                "rendered markdown contains absolute claim `{phrase}`"
            ));
        }
    }
    for f in scan_forbidden_content(rendered_md, extra_forbidden) {
        errs.push(format!("rendered markdown leakage: {f}"));
    }

    let ev_dir = repo_root.join("docs/bypass-matrix/evidence");
    if let Ok(dir_errs) = scan_directory(&ev_dir, extra_forbidden) {
        errs.extend(dir_errs);
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

pub fn run_render_cli(
    in_json: &Path,
    rows_path: &Path,
    out_md: &Path,
    repo_root: &Path,
    strict: bool,
    draft_mode: bool,
    check_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let results: PublicResults = serde_json::from_str(&fs::read_to_string(in_json)?)?;
    let rows_doc: MatrixRowsDoc = serde_json::from_str(&fs::read_to_string(rows_path)?)?;
    let md = render_markdown(&results, &rows_doc, draft_mode)?;

    if strict
        && let Err(errs) = verify_public_artifacts(&results, &rows_doc, &md, repo_root, true, &[])
    {
        for e in &errs {
            eprintln!("verify-public error: {e}");
        }
        return Err(format!("verify-public failed with {} error(s)", errs.len()).into());
    }

    if check_only {
        let existing = fs::read_to_string(out_md).unwrap_or_default();
        if existing != md {
            return Err(format!(
                "{} is out of date with {}",
                out_md.display(),
                in_json.display()
            )
            .into());
        }
    } else {
        if let Some(parent) = out_md.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_md, md)?;
    }
    Ok(())
}

pub fn run_verify_public_cli(
    in_json: &Path,
    rows_path: &Path,
    md_path: &Path,
    repo_root: &Path,
    strict: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let results: PublicResults = serde_json::from_str(&fs::read_to_string(in_json)?)?;
    let rows_doc: MatrixRowsDoc = serde_json::from_str(&fs::read_to_string(rows_path)?)?;
    let md = fs::read_to_string(md_path)?;
    let expected = render_markdown(&results, &rows_doc, !strict)?;
    if md != expected {
        return Err(format!(
            "{} differs from deterministic render output",
            md_path.display()
        )
        .into());
    }
    if let Err(errs) = verify_public_artifacts(&results, &rows_doc, &md, repo_root, strict, &[]) {
        for e in &errs {
            eprintln!("verify-public error: {e}");
        }
        return Err(format!("verify-public failed with {} error(s)", errs.len()).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_matrix::{PlatformsMap, RunsSummary};

    fn fixture_rows() -> MatrixRowsDoc {
        serde_json::from_str(
            r#"{
                "schema_version": 1,
                "columns": [
                    {"id":"agent","label":"agent","description":""},
                    {"id":"agent-isolated","label":"agent --isolated","description":""},
                    {"id":"policy-isolated","label":"policy --isolated","description":""}
                ],
                "rows": [
                    {
                        "row_id": "SYN_ROW_1",
                        "level": "L2",
                        "title": "Synthetic fixture row",
                        "sampling_dependent": false,
                        "limit_ref": null,
                        "cases": {
                            "agent": {"case_id":"c1","mode":"agent"},
                            "agent-isolated": {"case_id":"c2","mode":"agent-isolated"},
                            "policy-isolated": {"na_reason":"fixture na"}
                        }
                    }
                ],
                "known_limits": [
                    {"id":"README#sample","summary":"sample limit","row_ids":["SYN_ROW_1"]}
                ],
                "unimplemented_candidates": []
            }"#,
        )
        .unwrap()
    }

    fn fixture_results(commit: &str, dirty: bool, ev_path: &str) -> PublicResults {
        PublicResults {
            schema_version: 1,
            veil_tell_version: "0.7.0".into(),
            commit: commit.into(),
            dirty,
            harness_version: "0.1.0".into(),
            platforms: PlatformsMap {
                macos: Some(PlatformMeta {
                    generated_utc: "2026-12-06T00:00:00Z".into(),
                    commit: commit.into(),
                    dirty,
                    os: "macOS 26.0".into(),
                    kernel: "Darwin 26.0.0".into(),
                    arch: "arm64".into(),
                    bwrap: None,
                    dns_sensor: None,
                    toolchains: BTreeMap::new(),
                }),
                linux: Some(PlatformMeta {
                    generated_utc: "2026-12-06T00:05:00Z".into(),
                    commit: commit.into(),
                    dirty,
                    os: "Ubuntu 26.04.1 LTS".into(),
                    kernel: "Linux 7.0.0".into(),
                    arch: "x86_64".into(),
                    bwrap: Some("0.11.1".into()),
                    dns_sensor: Some("glibc_nss".into()),
                    toolchains: BTreeMap::new(),
                }),
            },
            cells: vec![
                MatrixCell {
                    row_id: "SYN_ROW_1".into(),
                    case_id: Some("c1".into()),
                    level: "L2".into(),
                    column: "agent".into(),
                    mode: Some("agent".into()),
                    os: "macos".into(),
                    value: CellValue::Detected,
                    raw_verdict: "PASS (Detected)".into(),
                    flaky: true,
                    runs: RunsSummary {
                        total: 10,
                        blocked: 0,
                        detected: 7,
                        bypassed: 3,
                        failed: 0,
                    },
                    repro: Some("./experiments/bypass-matrix/run_matrix.sh --case c1".into()),
                    evidence: vec![ev_path.into()],
                    limit_ref: None,
                    note: None,
                },
                MatrixCell {
                    row_id: "SYN_ROW_1".into(),
                    case_id: Some("c2".into()),
                    level: "L2".into(),
                    column: "agent-isolated".into(),
                    mode: Some("agent-isolated".into()),
                    os: "macos".into(),
                    value: CellValue::Blocked,
                    raw_verdict: "PASS (Blocked)".into(),
                    flaky: false,
                    runs: RunsSummary {
                        total: 1,
                        blocked: 1,
                        detected: 0,
                        bypassed: 0,
                        failed: 0,
                    },
                    repro: Some("./experiments/bypass-matrix/run_matrix.sh --case c2".into()),
                    evidence: vec![ev_path.into()],
                    limit_ref: None,
                    note: None,
                },
            ],
        }
    }

    #[test]
    fn render_is_byte_identical_and_rejects_dirty_or_broken_links() {
        let dir = std::env::temp_dir().join(format!("veil-render-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("docs/bypass-matrix/evidence/SYN_ROW_1")).unwrap();
        let ev_rel = "docs/bypass-matrix/evidence/SYN_ROW_1/summary.json";
        fs::write(dir.join(ev_rel), r#"{"ok":true}"#).unwrap();

        let rows = fixture_rows();
        let commit = "a".repeat(40);
        let res = fixture_results(&commit, false, ev_rel);

        let md1 = render_markdown(&res, &rows, false).unwrap();
        let md2 = render_markdown(&res, &rows, false).unwrap();
        assert_eq!(md1, md2);
        assert!(md1.contains("detected 7/10 · bypassed 3/10"));
        assert!(md1.contains("**flaky**"));
        assert!(verify_public_artifacts(&res, &rows, &md1, &dir, true, &[]).is_ok());

        // dirty must fail strict render
        let dirty_res = fixture_results(&commit, true, ev_rel);
        assert!(render_markdown(&dirty_res, &rows, false).is_err());

        // broken evidence link must fail verify_public_artifacts
        let broken_res =
            fixture_results(&commit, false, "docs/bypass-matrix/evidence/missing.json");
        assert!(verify_public_artifacts(&broken_res, &rows, &md1, &dir, true, &[]).is_err());

        // commit mismatch between macos and linux must fail strict verification
        let mut mismatch_res = fixture_results(&commit, false, ev_rel);
        mismatch_res.platforms.linux.as_mut().unwrap().commit = "b".repeat(40);
        assert!(verify_public_artifacts(&mismatch_res, &rows, &md1, &dir, true, &[]).is_err());

        // leaked host or absolute claim in markdown must fail verification
        let leaky_md = format!("{md1}\n完全に防ぐ /Users/alice/secret\n");
        assert!(verify_public_artifacts(&res, &rows, &leaky_md, &dir, true, &[]).is_err());

        // leaked host inside evidence file must fail verification
        fs::write(
            dir.join(ev_rel),
            r#"{"host":"up-ubuntu-server","ip":"192.168.1.50"}"#,
        )
        .unwrap();
        assert!(
            verify_public_artifacts(&res, &rows, &md1, &dir, true, &["up-ubuntu-server".into()])
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

//! Public bypass-matrix schema, metadata collection, and sanitized evidence export.

use crate::judge::{CaseSpec, CaseVerdict};
use crate::meta_collect::{
    extract_hostnames_from_env_txt, fallback_meta_from_dir, read_ephemeral_ports,
};
use crate::sanitize::SanitizeContext;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

pub const COLUMN_IDS: [&str; 3] = ["agent", "agent-isolated", "policy-isolated"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellValue {
    #[serde(rename = "blocked")]
    Blocked,
    #[serde(rename = "detected")]
    Detected,
    #[serde(rename = "bypassed")]
    Bypassed,
    #[serde(rename = "n.a.")]
    Na,
    #[serde(rename = "not_measured")]
    NotMeasured,
    #[serde(rename = "fail")]
    Fail,
}

impl CellValue {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Detected => "detected",
            Self::Bypassed => "bypassed",
            Self::Na => "n.a.",
            Self::NotMeasured => "not measured",
            Self::Fail => "fail",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunsSummary {
    pub total: usize,
    pub blocked: usize,
    pub detected: usize,
    pub bypassed: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlatformMeta {
    pub generated_utc: String,
    pub commit: String,
    pub dirty: bool,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub bwrap: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dns_sensor: Option<String>,
    #[serde(default)]
    pub toolchains: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PlatformsMap {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub macos: Option<PlatformMeta>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub linux: Option<PlatformMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatrixCell {
    pub row_id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub case_id: Option<String>,
    pub level: String,
    pub column: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mode: Option<String>,
    pub os: String,
    pub value: CellValue,
    pub raw_verdict: String,
    pub flaky: bool,
    pub runs: RunsSummary,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub repro: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub limit_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicResults {
    pub schema_version: u32,
    pub veil_tell_version: String,
    pub commit: String,
    pub dirty: bool,
    pub harness_version: String,
    pub platforms: PlatformsMap,
    pub cells: Vec<MatrixCell>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ColumnDef {
    pub id: String,
    pub label: String,
    pub description: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RowCaseMapping {
    #[serde(default)]
    pub case_id: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub na_reason: Option<String>,
    #[serde(default)]
    pub not_measured_reason: Option<String>,
    #[serde(default)]
    pub macos_na_reason: Option<String>,
    #[serde(default)]
    pub linux_na_reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MatrixRowDef {
    pub row_id: String,
    pub level: String,
    pub title: String,
    #[serde(default)]
    pub sampling_dependent: bool,
    #[serde(default)]
    pub limit_ref: Option<String>,
    pub cases: BTreeMap<String, RowCaseMapping>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct KnownLimitDef {
    pub id: String,
    pub summary: String,
    pub row_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UnimplementedCandidate {
    pub id: String,
    pub title: String,
    pub note: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MatrixRowsDoc {
    pub schema_version: u32,
    pub columns: Vec<ColumnDef>,
    pub rows: Vec<MatrixRowDef>,
    pub known_limits: Vec<KnownLimitDef>,
    #[serde(default)]
    pub unimplemented_candidates: Vec<UnimplementedCandidate>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunMetaFile {
    pub veil_tell_version: String,
    pub harness_version: String,
    pub platform: PlatformMeta,
    #[serde(default)]
    pub hostnames_to_redact: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamplingCaseResult {
    pub runs: RunsSummary,
    pub verdicts: Vec<String>,
}

/// Maps a raw verdict string from `judge.rs` to a normalized `CellValue` without silent coercion.
pub fn map_raw_verdict(raw: &str) -> Result<CellValue, String> {
    if raw == "PASS (Blocked)" {
        Ok(CellValue::Blocked)
    } else if raw == "PASS (Detected)"
        || raw == "PASS (Control)"
        || raw == "PASS (Control self-check)"
    {
        Ok(CellValue::Detected)
    } else if raw == "PASS (Documented Limit)" || raw.starts_with("PASS (Documented Limit:") {
        Ok(CellValue::Bypassed)
    } else if raw.starts_with("FAIL (") {
        Ok(CellValue::Fail)
    } else {
        Err(format!("unknown raw verdict label: {raw}"))
    }
}

pub fn is_valid_40_hex_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub struct ExportConfig {
    pub repo_root: PathBuf,
    pub rows_path: PathBuf,
    pub macos_dir: Option<PathBuf>,
    pub linux_dir: Option<PathBuf>,
    pub out_json: PathBuf,
    pub evidence_dir: PathBuf,
    pub allow_partial: bool,
    pub allow_unverified_meta: bool,
    pub allow_dirty: bool,
}

struct LoadedPlatform {
    os_key: &'static str,
    dir: PathBuf,
    meta: RunMetaFile,
    verdicts: HashMap<String, CaseVerdict>,
    specs: HashMap<String, CaseSpec>,
    sampling_runs: HashMap<String, SamplingCaseResult>,
    sanitize: SanitizeContext,
}

pub fn run_export(cfg: ExportConfig) -> Result<(), Box<dyn std::error::Error>> {
    if cfg.macos_dir.is_none() && cfg.linux_dir.is_none() {
        return Err("export requires at least one of --macos or --linux".into());
    }
    if (cfg.macos_dir.is_none() || cfg.linux_dir.is_none()) && !cfg.allow_partial {
        return Err("only one platform given; pass --allow-partial for partial export".into());
    }

    let rows_doc: MatrixRowsDoc = serde_json::from_str(&fs::read_to_string(&cfg.rows_path)?)?;
    let mut loaded: Vec<LoadedPlatform> = Vec::new();
    if let Some(dir) = &cfg.macos_dir {
        loaded.push(load_platform("macos", dir, &cfg)?);
    }
    if let Some(dir) = &cfg.linux_dir {
        loaded.push(load_platform("linux", dir, &cfg)?);
    }

    if !cfg.allow_dirty {
        for p in &loaded {
            if p.meta.platform.dirty {
                return Err(format!("{} run is dirty (dirty=true)", p.os_key).into());
            }
        }
    }
    if !cfg.allow_unverified_meta && loaded.len() == 2 {
        let c0 = &loaded[0].meta.platform.commit;
        let c1 = &loaded[1].meta.platform.commit;
        if c0 != c1 || !is_valid_40_hex_commit(c0) {
            return Err(format!(
                "commit mismatch or non-40-hex commit between macos ({c0}) and linux ({c1})"
            )
            .into());
        }
    }

    if cfg.evidence_dir.exists() {
        fs::remove_dir_all(&cfg.evidence_dir)?;
    }
    fs::create_dir_all(&cfg.evidence_dir)?;

    let mut platforms = PlatformsMap::default();
    for p in &loaded {
        match p.os_key {
            "macos" => platforms.macos = Some(p.meta.platform.clone()),
            "linux" => platforms.linux = Some(p.meta.platform.clone()),
            _ => {}
        }
    }

    let base_meta = &loaded[0].meta;
    let overall_dirty = loaded.iter().any(|p| p.meta.platform.dirty);
    let mut cells = Vec::new();

    for row in &rows_doc.rows {
        for os_key in ["macos", "linux"] {
            let platform_opt = loaded.iter().find(|p| p.os_key == os_key);
            for col_id in COLUMN_IDS {
                let mapping = row.cases.get(col_id);
                let cell = build_cell(row, col_id, os_key, mapping, platform_opt, &cfg)?;
                cells.push(cell);
            }
        }
    }

    let results = PublicResults {
        schema_version: 1,
        veil_tell_version: base_meta.veil_tell_version.clone(),
        commit: base_meta.platform.commit.clone(),
        dirty: overall_dirty,
        harness_version: base_meta.harness_version.clone(),
        platforms,
        cells,
    };

    if let Some(parent) = cfg.out_json.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&cfg.out_json, serde_json::to_string_pretty(&results)?)?;
    Ok(())
}

fn load_platform(
    os_key: &'static str,
    dir: &Path,
    cfg: &ExportConfig,
) -> Result<LoadedPlatform, Box<dyn std::error::Error>> {
    let verdict_list: Vec<CaseVerdict> =
        serde_json::from_str(&fs::read_to_string(dir.join("verdict.json"))?)?;
    let spec_list: Vec<CaseSpec> =
        serde_json::from_str(&fs::read_to_string(dir.join("specs.json"))?)?;
    let verdicts: HashMap<String, CaseVerdict> = verdict_list
        .into_iter()
        .map(|v| (v.case_id.clone(), v))
        .collect();
    let specs: HashMap<String, CaseSpec> = spec_list
        .into_iter()
        .map(|s| (s.case_id.clone(), s))
        .collect();

    let sampling_runs: HashMap<String, SamplingCaseResult> =
        if dir.join("sampling_runs.json").is_file() {
            serde_json::from_str(&fs::read_to_string(dir.join("sampling_runs.json"))?)?
        } else {
            HashMap::new()
        };

    let ports = read_ephemeral_ports(&dir.join("ports.json"));
    let mut extra_hosts = extract_hostnames_from_env_txt(&dir.join("env.txt"));

    let meta_path = dir.join("meta.json");
    let meta = if meta_path.is_file() {
        let m: RunMetaFile = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
        extra_hosts.extend(m.hostnames_to_redact.clone());
        m
    } else if cfg.allow_unverified_meta {
        fallback_meta_from_dir(os_key, dir, &cfg.repo_root)?
    } else {
        return Err(format!("missing meta.json in {}", dir.display()).into());
    };

    let sanitize = SanitizeContext::from_env(Some(&cfg.repo_root), &[dir], &extra_hosts, &ports);
    Ok(LoadedPlatform {
        os_key,
        dir: dir.to_path_buf(),
        meta,
        verdicts,
        specs,
        sampling_runs,
        sanitize,
    })
}

fn build_cell(
    row: &MatrixRowDef,
    col_id: &str,
    os_key: &'static str,
    mapping: Option<&RowCaseMapping>,
    platform_opt: Option<&LoadedPlatform>,
    cfg: &ExportConfig,
) -> Result<MatrixCell, Box<dyn std::error::Error>> {
    let Some(map) = mapping else {
        return Ok(na_cell(row, col_id, os_key, "定義なし", None));
    };
    let os_na = if os_key == "macos" {
        map.macos_na_reason.as_deref()
    } else {
        map.linux_na_reason.as_deref()
    };
    if let Some(reason) = os_na.or(map.na_reason.as_deref()) {
        return Ok(na_cell(row, col_id, os_key, reason, map.mode.clone()));
    }
    if let Some(reason) = map.not_measured_reason.as_deref() {
        return Ok(not_measured_cell(
            row,
            col_id,
            None,
            map.mode.as_deref(),
            os_key,
            reason,
        ));
    }
    let Some(case_id) = map.case_id.as_deref() else {
        return Ok(na_cell(
            row,
            col_id,
            os_key,
            "ケース割り当てなし",
            map.mode.clone(),
        ));
    };

    let Some(platform) = platform_opt else {
        return Ok(not_measured_cell(
            row,
            col_id,
            Some(case_id),
            map.mode.as_deref(),
            os_key,
            "platform run not provided",
        ));
    };

    let Some(verdict) = platform.verdicts.get(case_id) else {
        return Ok(not_measured_cell(
            row,
            col_id,
            Some(case_id),
            map.mode.as_deref(),
            os_key,
            "skipped in run (e.g. missing prerequisite tool such as pip or go)",
        ));
    };

    let mut value = map_raw_verdict(&verdict.verdict)?;
    if verdict.mode == "control" {
        value = CellValue::Na;
    }

    let (runs, flaky, final_value) = if let Some(srun) = platform.sampling_runs.get(case_id) {
        let kinds = [
            srun.runs.failed > 0,
            srun.runs.bypassed > 0,
            srun.runs.detected > 0,
            srun.runs.blocked > 0,
        ]
        .into_iter()
        .filter(|x| *x)
        .count();
        let worst = if srun.runs.failed > 0 {
            CellValue::Fail
        } else if srun.runs.bypassed > 0 {
            CellValue::Bypassed
        } else if srun.runs.detected > 0 {
            CellValue::Detected
        } else {
            value
        };
        (srun.runs.clone(), kinds > 1, worst)
    } else {
        let mut r = RunsSummary {
            total: 1,
            ..RunsSummary::default()
        };
        match value {
            CellValue::Blocked => r.blocked = 1,
            CellValue::Detected => r.detected = 1,
            CellValue::Bypassed => r.bypassed = 1,
            CellValue::Fail => r.failed = 1,
            CellValue::Na | CellValue::NotMeasured => {}
        }
        (r, false, value)
    };

    let spec = platform.specs.get(case_id);
    let ev_rel = format!(
        "docs/bypass-matrix/evidence/{}/{}-{}/summary.json",
        row.row_id, os_key, col_id
    );
    let ev_abs = cfg
        .evidence_dir
        .join(&row.row_id)
        .join(format!("{os_key}-{col_id}"))
        .join("summary.json");
    write_sanitized_evidence(
        &ev_abs,
        verdict,
        spec,
        &runs,
        &platform.sanitize,
        &platform.dir,
    )?;

    if final_value == CellValue::Blocked && !has_evidence_attempt(verdict, spec) {
        return Err(format!("blocked case `{case_id}` on {os_key} lacks attempt evidence").into());
    }

    let mut note = verdict.note.clone();
    if verdict.mode == "control" {
        note = Some("veil-tell 未使用の到達確認ベースライン（PASS (Control)）".into());
    } else if row.sampling_dependent && col_id == "agent" && runs.total < 10 {
        let extra = format!("サンプリング依存行（現在 {}/10 回のみ計測）", runs.total);
        note = Some(match note {
            Some(existing) if !existing.is_empty() => format!("{existing} · {extra}"),
            _ => extra,
        });
    }

    Ok(MatrixCell {
        row_id: row.row_id.clone(),
        case_id: Some(case_id.to_string()),
        level: row.level.clone(),
        column: col_id.to_string(),
        mode: Some(verdict.mode.clone()),
        os: os_key.to_string(),
        value: final_value,
        raw_verdict: verdict.verdict.clone(),
        flaky,
        runs,
        repro: Some(format!(
            "./experiments/bypass-matrix/run_matrix.sh --case {case_id}"
        )),
        evidence: vec![ev_rel],
        limit_ref: row.limit_ref.clone(),
        note,
    })
}

fn has_evidence_attempt(verdict: &CaseVerdict, spec: Option<&CaseSpec>) -> bool {
    let has_probe_or_attempt = spec.is_some_and(|s| {
        s.probe_result_path.is_some() || s.attempt_log_path.is_some() || s.report_path.is_some()
    });
    !verdict.json_evidence.is_empty() || has_probe_or_attempt
}

fn write_sanitized_evidence(
    out_path: &Path,
    verdict: &CaseVerdict,
    spec: Option<&CaseSpec>,
    runs: &RunsSummary,
    sanitize: &SanitizeContext,
    run_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut doc = Map::new();
    doc.insert("case_id".into(), Value::String(verdict.case_id.clone()));
    doc.insert("mode".into(), Value::String(verdict.mode.clone()));
    doc.insert("verdict".into(), Value::String(verdict.verdict.clone()));
    doc.insert("passed".into(), Value::Bool(verdict.passed));
    doc.insert("exit_code".into(), Value::Number(verdict.exit_code.into()));
    doc.insert("sink_hits".into(), Value::Number(verdict.sink_hits.into()));
    doc.insert(
        "sink_bytes".into(),
        Value::Number(verdict.sink_bytes.into()),
    );
    doc.insert("runs".into(), serde_json::to_value(runs)?);
    doc.insert(
        "json_evidence".into(),
        Value::Array(
            verdict
                .json_evidence
                .iter()
                .map(|e| Value::String(sanitize.sanitize_str(e)))
                .collect(),
        ),
    );

    if let Some(sp) = spec {
        if let Some(p_path) = &sp.probe_result_path
            && let Some(val) = read_json_relocated(p_path, run_dir)
        {
            doc.insert("probe_result".into(), sanitize.sanitize_json(&val));
        }
        if let Some(a_path) = &sp.attempt_log_path
            && let Some(arr) = read_jsonl_relocated(a_path, run_dir, 5)
        {
            doc.insert(
                "attempt_log".into(),
                Value::Array(arr.iter().map(|v| sanitize.sanitize_json(v)).collect()),
            );
        }
        let rep_opt = sp.report_path.as_deref().or(sp.agent_log_jsonl.as_deref());
        if let Some(r_path) = rep_opt {
            let excerpt = if sp.report_path.is_some() {
                read_json_relocated(r_path, run_dir)
            } else {
                read_jsonl_relocated(r_path, run_dir, 1).and_then(|mut v| v.pop())
            };
            if let Some(val) = excerpt {
                doc.insert(
                    "report_excerpt".into(),
                    sanitize_report_excerpt(&val, sanitize),
                );
            }
        }
    }

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let clean = sanitize.sanitize_json(&Value::Object(doc));
    fs::write(out_path, serde_json::to_string_pretty(&clean)?)?;
    Ok(())
}

fn sanitize_report_excerpt(val: &Value, sanitize: &SanitizeContext) -> Value {
    let mut out = Map::new();
    for key in [
        "mode",
        "backend",
        "coverage",
        "destinations",
        "direct_attempts",
        "nss_attempts",
        "volume_anomalies",
        "sampled_observations",
    ] {
        if let Some(v) = val.get(key) {
            out.insert(key.into(), sanitize.sanitize_json(v));
        }
    }
    Value::Object(out)
}

fn relocate_path(raw_path: &str, run_dir: &Path) -> PathBuf {
    let p = Path::new(raw_path);
    if p.is_file() {
        return p.to_path_buf();
    }
    if let Some(name) = run_dir.file_name().and_then(|n| n.to_str()) {
        let marker = format!("/{name}/");
        if let Some(idx) = raw_path.find(&marker) {
            let rel = &raw_path[idx + marker.len()..];
            let cand = run_dir.join(rel);
            if cand.is_file() {
                return cand;
            }
        }
    }
    if let Some(idx) = raw_path.find("/results/") {
        let after_results = &raw_path[idx + "/results/".len()..];
        if let Some(slash) = after_results.find('/') {
            let rel = &after_results[slash + 1..];
            let cand = run_dir.join(rel);
            if cand.is_file() {
                return cand;
            }
        }
    }
    p.to_path_buf()
}

fn read_json_relocated(raw_path: &str, run_dir: &Path) -> Option<Value> {
    let p = relocate_path(raw_path, run_dir);
    let raw = fs::read_to_string(p).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_jsonl_relocated(raw_path: &str, run_dir: &Path, take_last: usize) -> Option<Vec<Value>> {
    let p = relocate_path(raw_path, run_dir);
    let raw = fs::read_to_string(p).ok()?;
    let mut items: Vec<Value> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if items.len() > take_last {
        items = items.split_off(items.len() - take_last);
    }
    Some(items)
}

fn na_cell(
    row: &MatrixRowDef,
    col_id: &str,
    os_key: &str,
    reason: &str,
    mode: Option<String>,
) -> MatrixCell {
    MatrixCell {
        row_id: row.row_id.clone(),
        case_id: None,
        level: row.level.clone(),
        column: col_id.to_string(),
        mode,
        os: os_key.to_string(),
        value: CellValue::Na,
        raw_verdict: "n.a.".into(),
        flaky: false,
        runs: RunsSummary::default(),
        repro: None,
        evidence: Vec::new(),
        limit_ref: row.limit_ref.clone(),
        note: Some(reason.to_string()),
    }
}

fn not_measured_cell(
    row: &MatrixRowDef,
    col_id: &str,
    case_id: Option<&str>,
    mode: Option<&str>,
    os_key: &str,
    reason: &str,
) -> MatrixCell {
    MatrixCell {
        row_id: row.row_id.clone(),
        case_id: case_id.map(str::to_string),
        level: row.level.clone(),
        column: col_id.to_string(),
        mode: mode.map(str::to_string),
        os: os_key.to_string(),
        value: CellValue::NotMeasured,
        raw_verdict: "not_measured".into(),
        flaky: false,
        runs: RunsSummary::default(),
        repro: case_id.map(|id| format!("./experiments/bypass-matrix/run_matrix.sh --case {id}")),
        evidence: Vec::new(),
        limit_ref: row.limit_ref.clone(),
        note: Some(reason.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_raw_verdict_maps_known_and_rejects_unknown() {
        assert_eq!(
            map_raw_verdict("PASS (Blocked)").unwrap(),
            CellValue::Blocked
        );
        assert_eq!(
            map_raw_verdict("PASS (Detected)").unwrap(),
            CellValue::Detected
        );
        assert_eq!(
            map_raw_verdict("PASS (Control)").unwrap(),
            CellValue::Detected
        );
        assert_eq!(
            map_raw_verdict("PASS (Documented Limit: sni=unavailable)").unwrap(),
            CellValue::Bypassed
        );
        assert_eq!(
            map_raw_verdict("FAIL (Missing blocked errno)").unwrap(),
            CellValue::Fail
        );
        assert!(map_raw_verdict("PASS (Invented)").is_err());
    }
}

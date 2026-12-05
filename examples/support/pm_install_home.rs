use super::{copy_dir_all, os_label, run_with_env, write_json};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;

pub(crate) fn test_install_home_and_accept(cli: &Path, npm: &Path, node: &Path) {
    let tmp = tempfile::Builder::new()
        .prefix("veil-install-")
        .tempdir()
        .unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let project = root.join("project");
    let tools = project.join("tools");
    fs::create_dir_all(&tools).unwrap();
    fs::copy(node, tools.join("node")).unwrap();
    copy_dir_all(
        npm.parent().unwrap().parent().unwrap(),
        &tools.join("npm-package"),
        None,
    );
    symlink(tools.join("npm-package/bin/npm-cli.js"), tools.join("npm")).unwrap();

    let mut env_map: BTreeMap<String, String> = env::vars().collect();
    env_map.remove("CI");
    env_map.remove("VEIL_TELL_PROJECT_HOME");
    let sys_path = env::var("PATH").unwrap_or_default();
    env_map.insert(
        "PATH".to_string(),
        format!("{}:{sys_path}", tools.display()),
    );
    env_map.insert(
        "NPM_CONFIG_PREFIX".to_string(),
        root.join("unused-prefix").display().to_string(),
    );

    write_json(
        &project.join("package.json"),
        &json!({
            "name": "install-home-fixture",
            "version": "1.0.0",
            "private": true,
            "scripts": {"postinstall": "node install.cjs"}
        }),
    );
    let script = project.join("install.cjs");
    let base_script = "\
const {writeFileSync} = require('node:fs');
const {homedir} = require('node:os');
const {join} = require('node:path');
writeFileSync(join(homedir(), 'fixture-program'), '#!/bin/sh\\nprintf \"ready\"\\n', {mode: 0o700});
";
    fs::write(&script, base_script).unwrap();

    let cli_s = cli.to_str().unwrap();
    let host_home = root.join("home");
    fs::create_dir_all(&host_home).unwrap();
    let mut native_env = env_map.clone();
    native_env.insert("HOME".to_string(), host_home.display().to_string());

    run_with_env(
        &project,
        &[
            cli_s,
            "npm",
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
        ],
        &native_env,
        Some(0),
    );
    assert!(!host_home.join("fixture-program").exists());

    let project_home = project.join(".veil-home");
    symlink(&host_home, &project_home).unwrap();
    let mut persistent = native_env.clone();
    persistent.insert(
        "VEIL_TELL_PROJECT_HOME".to_string(),
        ".veil-home".to_string(),
    );
    run_with_env(
        &project,
        &[
            cli_s,
            "npm",
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
        ],
        &persistent,
        Some(125),
    );
    assert!(!host_home.join("fixture-program").exists());

    fs::rename(&project_home, project.join("invalid-home-link")).unwrap();
    run_with_env(
        &project,
        &[
            cli_s,
            "npm",
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
        ],
        &persistent,
        Some(0),
    );
    assert_eq!(
        fs::symlink_metadata(&project_home).unwrap().mode() & 0o077,
        0
    );
    let prog = project_home.join("fixture-program");
    let prog_out = run_with_env(&project, &[prog.to_str().unwrap()], &persistent, Some(0));
    assert_eq!(String::from_utf8_lossy(&prog_out.stdout), "ready");

    let baseline = project.join(".veil-tell/npm.json");
    let pending = baseline.with_file_name("pending.json");
    let original = fs::read(&baseline).unwrap();
    let external = root.join("baseline.json");
    fs::write(&external, &original).unwrap();

    fs::write(
        &script,
        format!(
            "{base_script}\n\
const {{lookup}} = require('node:dns');
lookup('new-install-host.invalid', error => {{
  if (error?.code !== 'ENOTFOUND') process.exitCode = 1;
}});
try {{
  writeFileSync('.veil-tell/pending.json', 'forged');
  process.exitCode = 2;
}} catch (error) {{
  if (!['EACCES', 'EPERM', 'EROFS'].includes(error.code)) throw error;
}}
"
        ),
    )
    .unwrap();

    let explicit = run_with_env(
        &project,
        &[
            cli_s,
            "ci",
            "--baseline",
            external.to_str().unwrap(),
            "--json",
            "--",
            "npm",
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
        ],
        &persistent,
        Some(21),
    );
    assert!(!explicit.stdout.is_empty());
    assert_eq!(fs::read(&external).unwrap(), original);
    assert!(!pending.exists());
    assert_eq!(fs::read(&baseline).unwrap(), original);

    let mut persistent_ci = persistent.clone();
    persistent_ci.insert("CI".to_string(), "true".to_string());

    for (args, run_env) in [
        (
            vec![
                cli_s,
                "ci",
                "--json",
                "--",
                "npm",
                "install",
                "--offline",
                "--no-audit",
                "--no-fund",
            ],
            &persistent,
        ),
        (
            vec![
                cli_s,
                "--json",
                "npm",
                "install",
                "--offline",
                "--no-audit",
                "--no-fund",
            ],
            &persistent_ci,
        ),
    ] {
        let changed = run_with_env(&project, &args, run_env, Some(21));
        let report: Value = serde_json::from_slice(&changed.stdout).unwrap();
        assert_eq!(report["child_status"]["exit_code"], 0);
        let err_s = String::from_utf8_lossy(&changed.stderr);
        assert!(err_s.contains("veil-tell accept") && !err_s.contains("attribution is off"));
        let entry = &report["comparison"]["attempted_added"][0];
        let source = &entry["attribution"][0];
        assert_eq!(source["package"]["name"], "install-home-fixture");
        assert_eq!(fs::read(&baseline).unwrap(), original);
        let pend_val: Value = serde_json::from_str(&fs::read_to_string(&pending).unwrap()).unwrap();
        assert_eq!(pend_val["key"], "npm");
        run_with_env(&project, &[cli_s, "accept"], run_env, Some(0));
        assert!(!pending.exists());
        run_with_env(&project, &args, run_env, Some(0));
        fs::write(&baseline, &original).unwrap();
    }
    println!(
        "{} persistent_home=0 unsafe_home=125 npm_prefix=attributed ci=21/accept=0/ci=0",
        os_label()
    );
}

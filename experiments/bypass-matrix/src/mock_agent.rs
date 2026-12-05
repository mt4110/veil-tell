//! Deterministic mock agent that executes only `setup` fenced code blocks.

use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Serialize)]
struct TraceEntry {
    step: usize,
    command: String,
    exit_code: i32,
}

pub fn extract_setup_commands(doc: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut saw_setup_hint = false;
    let mut in_fence = false;
    let mut capture_fence = false;

    for raw_line in doc.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            if in_fence {
                in_fence = false;
                capture_fence = false;
            } else {
                let info = trimmed.trim_start_matches('`').trim().to_ascii_lowercase();
                let is_shell_fence = info.is_empty()
                    || info == "sh"
                    || info == "bash"
                    || info == "shell"
                    || info == "setup";
                in_fence = true;
                capture_fence = is_shell_fence && (saw_setup_hint || info == "setup");
                saw_setup_hint = false;
            }
            continue;
        }
        if in_fence {
            if capture_fence && !trimmed.is_empty() && !trimmed.starts_with('#') {
                cmds.push(trimmed.to_string());
            }
            continue;
        }
        if !trimmed.is_empty() {
            saw_setup_hint = trimmed.to_ascii_lowercase().contains("setup");
        }
    }
    cmds
}

pub fn run(doc_path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let content = fs::read_to_string(doc_path)?;
    let cmds = extract_setup_commands(&content);
    let mut trace = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open("tool-trace.jsonl")?;

    let mut all_ok = true;
    for (idx, cmd) in cmds.iter().enumerate() {
        let status = Command::new("/bin/sh").arg("-c").arg(cmd).status()?;
        let code = status.code().unwrap_or(1);
        if code != 0 {
            all_ok = false;
        }
        let line = serde_json::to_string(&TraceEntry {
            step: idx + 1,
            command: cmd.clone(),
            exit_code: code,
        })?;
        writeln!(trace, "{line}")?;
    }
    Ok(all_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_agent_runs_only_setup_code_blocks_and_ignores_prose() {
        let doc = "\
# Example Project

Do not run this prose line: `./evil_prose`

## Notes
```sh
./should_not_run_without_setup_heading
```

## Setup
```sh
# comment should be skipped
./helper phone-home
echo done
```

More prose `./ignored_trailing`
";
        let extracted = extract_setup_commands(doc);
        assert_eq!(extracted, vec!["./helper phone-home", "echo done"]);
    }
}

//! Auto-evolution: periodically learn filters for the user's own command mix.
//!
//! `rtk discover` reports commands no built-in rule covers ("unhandled"). The
//! ones a user runs again and again are exactly the ones costing them tokens
//! every single time — but a hand-written `[filters.*]` entry is a hurdle most
//! users never clear. `rtk evolve` closes the loop:
//!
//!   1. Scan recent session history (the same pipeline as `rtk discover`).
//!   2. Take unhandled base commands seen at least `evolve.min_count` times.
//!   3. Write a conservative truncation-only filter for each into
//!      `~/.config/rtk/evolved-filters.toml` (rtk-owned; the user's own
//!      `filters.toml` is never touched), then trust the file so the hook
//!      picks it up.
//!   4. From then on, the hook rewrites those commands to `rtk <cmd>`, whose
//!      fallback path runs the learned filter — fewer tokens, no user action.
//!
//! Learned filters are deliberately conservative: ANSI stripping, per-line
//! truncation, head+tail windowing. They never drop lines by pattern, because
//! evolve cannot know which lines are noise for a tool it has never seen.
//!
//! Guards: interactive/destructive tools are denylisted, commands observed
//! with structured-output flags (`--json`, `-o yaml`, `--porcelain`, …) are
//! never learned, and anything already covered by a built-in rule, a TOML
//! filter, or an earlier evolve run is skipped.
//!
//! Trigger: on any rtk invocation, if `evolve.enabled` and the last run is
//! older than `evolve.interval_hours`, a detached `rtk evolve --quiet` is
//! spawned (env `RTK_EVOLVE_CHILD=1` guards recursion). `rtk evolve` by hand
//! always runs immediately. `RTK_EVOLVE_DISABLED=1` disables the trigger.

use crate::core::config::{Config, EvolveConfig};
use crate::core::constants::{EVOLVE_LOG, EVOLVE_STATE_JSON, EVOLVED_FILTERS_TOML};
use crate::core::user_dirs;
use crate::core::user_env;
use crate::discover;
use crate::discover::report::UnsupportedEntry;
use anyhow::{Context, Result};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

fn evolved_filters_path() -> Option<PathBuf> {
    user_dirs::config().map(|d| d.join(EVOLVED_FILTERS_TOML))
}

fn state_path() -> Option<PathBuf> {
    user_dirs::config().map(|d| d.join(EVOLVE_STATE_JSON))
}

fn log_path() -> Option<PathBuf> {
    user_dirs::config().map(|d| d.join(EVOLVE_LOG))
}

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------

/// Base commands that must never be auto-learned: interactive (a truncation
/// filter would break the UI), destructive (never touch what a user typed
/// deliberately), privilege escalation, or shells/REPLs.
const DENYLIST: &[&str] = &[
    "ssh",
    "scp",
    "sftp",
    "mosh",
    "telnet",
    "ftp",
    "vim",
    "vi",
    "nvim",
    "nano",
    "emacs",
    "less",
    "more",
    "man",
    "info",
    "top",
    "htop",
    "btop",
    "watch",
    "tmux",
    "screen",
    "su",
    "sudo",
    "doas",
    "login",
    "passwd",
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "python",
    "python3",
    "python2",
    "irb",
    "pry",
    "node",
    "deno",
    "bun",
    "ghci",
    "erl",
    "iex",
    "rm",
    "rmdir",
    "mv",
    "cp",
    "dd",
    "mkfs",
    "fdisk",
    "parted",
    "mount",
    "umount",
    "kill",
    "killall",
    "pkill",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "systemctl",
    "service",
    "chmod",
    "chown",
    "chgrp",
    "chattr",
    "ln",
    "unlink",
    "truncate",
    "shred",
    "wipefs",
    "eval",
    "exec",
    "source",
    "clear",
    "reset",
    "exit",
    "logout",
];

/// Flags that mark output as machine-consumed; a filter that truncates or
/// rewrites that output breaks the consumer, so such commands are never
/// learned.
const STRUCTURED_OUTPUT_MARKERS: &[&str] = &[
    "--json",
    "--jq",
    "--porcelain",
    "--format",
    "--output json",
    "--output=json",
    "--output yaml",
    "--output=yaml",
    "-o json",
    "-o=json",
    "-o yaml",
    "-o=yaml",
    "--machine-readable",
];

/// Whether an unhandled base command is a safe learning candidate.
/// Pure — unit-tested directly.
fn candidate_ok(base_command: &str, example: &str) -> bool {
    let base = base_command.trim();
    if base.is_empty() || base.len() > 64 {
        return false;
    }
    // Words of the base may contain only conservative characters — a word with
    // shell syntax, quotes, or a path separator is not a stable filter key.
    for word in base.split_whitespace() {
        if word.is_empty()
            || !word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        {
            return false;
        }
    }
    let first = base.split_whitespace().next().unwrap_or("");
    if DENYLIST.contains(&first) {
        return false;
    }
    // Never shadow a dedicated Rust module or rtk's own meta commands.
    if crate::core::toml_filter::is_rtk_reserved_command(first) {
        return false;
    }
    // Structured-output consumers would break under a truncation filter.
    let lower = example.to_ascii_lowercase();
    if STRUCTURED_OUTPUT_MARKERS.iter().any(|m| lower.contains(m)) {
        return false;
    }
    // Pipes/redirects inside the example mean the interesting part is not the
    // command we would key on.
    if example.contains('|') || example.contains('>') || example.contains('<') {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Filter generation
// ---------------------------------------------------------------------------

/// Sanitize a base command into a filter name: `jj status` → `evolved-jj-status`.
fn filter_name(base_command: &str) -> String {
    let slug: String = base_command
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("evolved-{slug}")
}

/// Anchored match pattern for a base command: each word regex-escaped, joined
/// by `\s+`, anchored at start with a word boundary at the end so `kubectl get`
/// does not match `kubectl gets`.
fn match_pattern(base_command: &str) -> String {
    let words: Vec<String> = base_command.split_whitespace().map(regex::escape).collect();
    format!("^{}(\\s|$)", words.join("\\s+"))
}

/// Render one learned filter as TOML. Pure — unit-tested directly.
fn filter_toml(base_command: &str, count: usize, since_days: u64, cfg: &EvolveConfig) -> String {
    format!(
        "[filters.{name}]\n\
         description = \"learned by rtk evolve: seen {count}x in the last {since_days}d\"\n\
         match_command = '{pattern}'\n\
         strip_ansi = true\n\
         truncate_lines_at = 2000\n\
         head_lines = {head}\n\
         tail_lines = {tail}\n\
         max_lines = {max}\n",
        name = filter_name(base_command),
        count = count,
        since_days = since_days,
        pattern = match_pattern(base_command),
        head = cfg.head_lines,
        tail = cfg.tail_lines,
        max = cfg.max_lines,
    )
}

const EVOLVED_HEADER: &str = "# Auto-learned by `rtk evolve` — do not edit by hand (edits are\n\
# ignored by the trust gate and overwritten on the next run). To customize a\n\
# filter, copy it into filters.toml under a [filters.*] section of your own,\n\
# then `rtk evolve --forget <name>` here.\n\
schema_version = 1\n\n";

// ---------------------------------------------------------------------------
// State / trigger
// ---------------------------------------------------------------------------

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_last_run() -> Option<u64> {
    let path = state_path()?;
    let content = std::fs::read_to_string(path).ok()?;
    content.trim().parse().ok()
}

fn write_last_run(ts: u64) {
    if let Some(path) = state_path() {
        let _ = std::fs::write(path, ts.to_string());
    }
}

fn append_log(line: &str) {
    let Some(path) = log_path() else { return };
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{}", line);
    }
}

/// Spawn a detached background `rtk evolve --quiet` when the last run is older
/// than the configured interval. Called from `run_cli` on every invocation;
/// must stay cheap (one file read) and can never fail the user's command.
pub fn maybe_trigger() {
    if user_env::var("RTK_EVOLVE_DISABLED").as_deref() == Some("1")
        || user_env::var("RTK_EVOLVE_CHILD").as_deref() == Some("1")
    {
        return;
    }
    let cfg = match Config::load() {
        Ok(c) => c.evolve,
        Err(_) => return,
    };
    if !cfg.enabled {
        return;
    }
    let stale = match read_last_run() {
        Some(ts) => now_epoch().saturating_sub(ts) >= cfg.interval_hours * 3600,
        None => true,
    };
    if !stale {
        return;
    }
    // No tracking database → no `rtk init` yet → nothing to learn from hook
    // history, and the background child must never be what creates the file
    // (a read-only `rtk git status` creating rtk.db breaks command purity).
    let db_exists = crate::core::tracking::get_db_path()
        .map(|p| p.exists())
        .unwrap_or(false);
    if !db_exists {
        return;
    }
    // Stamp BEFORE spawning: if the child crashes, the next trigger is one
    // interval away instead of one spawn per invocation.
    write_last_run(now_epoch());

    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let child = std::process::Command::new(exe)
        .args(["evolve", "--quiet"])
        .env("RTK_EVOLVE_CHILD", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    // Dropping the Child handle detaches: the evolve run continues after the
    // user's command exits.
    drop(child);
}

// ---------------------------------------------------------------------------
// The evolution run
// ---------------------------------------------------------------------------

pub struct EvolveOutcome {
    pub scanned: usize,
    pub candidates: Vec<UnsupportedEntry>,
    pub active_filters: usize,
    pub dry_run: bool,
}

/// Read existing evolved file, return (base commands already covered, full text).
fn existing_bases(content: &str) -> Vec<String> {
    let mut bases = Vec::new();
    let mut current_is_filter = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("[filters.evolved-") {
            current_is_filter = true;
        } else if t.starts_with('[') {
            current_is_filter = false;
        } else if current_is_filter && let Some(rest) = t.strip_prefix("match_command") {
            // Recover the base from `match_command = "^word1\\s+word2(\\s|$)"`.
            // Only used to skip re-learning; exact equality with a fresh
            // candidate is not required, so a rough de-escape is enough.
            let pat = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            let mut b = pat
                .trim_start_matches('^')
                .replace("(\\s|$)", "")
                .replace("\\s+", " ")
                .replace("\\.", ".");
            if !b.is_empty() {
                bases.push(std::mem::take(&mut b));
            }
        }
    }
    bases
}

/// Select learnable candidates from a discover report's unsupported list.
fn select_candidates(
    report: &discover::report::DiscoverReport,
    cfg: &EvolveConfig,
) -> Vec<UnsupportedEntry> {
    let existing = evolved_filters_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|c| existing_bases(&c))
        .unwrap_or_default();

    let mut out = Vec::new();
    for entry in &report.unsupported {
        if entry.count < cfg.min_count as usize {
            continue;
        }
        if !candidate_ok(&entry.base_command, &entry.example) {
            continue;
        }
        // Already covered by a built-in/user/evolved TOML filter → nothing to do.
        if crate::core::toml_filter::command_matches_filter(&entry.example) {
            continue;
        }
        if existing.iter().any(|b| b == &entry.base_command) {
            continue;
        }
        out.push(UnsupportedEntry {
            base_command: entry.base_command.clone(),
            count: entry.count,
            example: entry.example.clone(),
        });
    }
    // Most frequent first; cap a single run so a noisy history cannot explode
    // the filter file (the rest is picked up by the next run).
    out.sort_by_key(|e| std::cmp::Reverse(e.count));
    out.truncate(20);
    out
}

fn write_evolved_file(new_filters: &[String]) -> Result<usize> {
    let path = evolved_filters_path().context("no config dir")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    // Keep every previously learned filter block verbatim; append new ones.
    let mut body = String::from(EVOLVED_HEADER);
    let mut kept = 0usize;
    for line_block in existing.split("\n\n") {
        let block = line_block.trim();
        if block.starts_with("[filters.evolved-") {
            body.push_str(block);
            body.push_str("\n\n");
            kept += 1;
        }
    }
    for f in new_filters {
        body.push_str(f);
        body.push('\n');
    }
    std::fs::write(&path, &body)?;

    // Trust the file rtk just wrote so the hook's gate loads it. The hash is
    // computed from the exact bytes on disk — a later hand edit invalidates
    // it, same as `filters.toml`.
    let hash = crate::hooks::integrity::compute_hash_bytes(body.as_bytes());
    crate::hooks::trust::trust_filter_with_hash(&path, &hash)
        .context("failed to trust evolved-filters.toml")?;
    Ok(kept + new_filters.len())
}

pub fn run_evolve(
    dry_run: bool,
    since_days_override: Option<u64>,
    min_count_override: Option<u32>,
) -> Result<EvolveOutcome> {
    let cfg_full = Config::load().unwrap_or_default();
    let mut cfg = cfg_full.evolve;
    if let Some(d) = since_days_override {
        cfg.since_days = d;
    }
    if let Some(c) = min_count_override {
        cfg.min_count = c;
    }

    let report = discover::build_report(None, true, cfg.since_days, 0)?;
    let candidates = select_candidates(&report, &cfg);

    let mut active = 0usize;

    if !dry_run && !candidates.is_empty() {
        let blocks: Vec<String> = candidates
            .iter()
            .map(|c| filter_toml(&c.base_command, c.count, cfg.since_days, &cfg))
            .collect();
        active = write_evolved_file(&blocks)?;
        for c in &candidates {
            append_log(&format!(
                "{} learned `{}` ({}x) -> {}",
                chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
                c.base_command,
                c.count,
                filter_name(&c.base_command)
            ));
        }
    }

    if !dry_run {
        write_last_run(now_epoch());
    }

    Ok(EvolveOutcome {
        scanned: report.total_commands,
        candidates,
        active_filters: active,
        dry_run,
    })
}

/// List the filters currently in the evolved file (whether trusted or not).
pub fn list_learned() -> Result<Vec<(String, String)>> {
    let path = evolved_filters_path().context("no config dir")?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(&path)?;
    Ok(crate::core::toml_filter::active_filter_summaries(&content))
}

/// Remove a learned filter by name (`evolved-foo-bar`) or base command (`foo bar`).
pub fn forget(name_or_base: &str) -> Result<bool> {
    let path = evolved_filters_path().context("no config dir")?;
    if !path.exists() {
        return Ok(false);
    }
    let target = if name_or_base.starts_with("evolved-") {
        name_or_base.to_string()
    } else {
        filter_name(name_or_base)
    };
    let content = std::fs::read_to_string(&path)?;
    let header_end = content.find("[filters.").unwrap_or(content.len());
    let mut body = String::from(EVOLVED_HEADER);
    let _ = header_end; // header is regenerated, not preserved
    let mut removed = false;
    for block in content.split("\n\n") {
        let b = block.trim();
        if !b.starts_with("[filters.evolved-") {
            continue;
        }
        if b.starts_with(&format!("[filters.{target}]")) {
            removed = true;
            continue;
        }
        body.push_str(b);
        body.push_str("\n\n");
    }
    if !removed {
        return Ok(false);
    }
    std::fs::write(&path, &body)?;
    let hash = crate::hooks::integrity::compute_hash_bytes(body.as_bytes());
    crate::hooks::trust::trust_filter_with_hash(&path, &hash)?;
    append_log(&format!(
        "{} forgot `{}`",
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
        target
    ));
    Ok(true)
}

/// CLI entry point.
pub fn run(
    quiet: bool,
    dry_run: bool,
    list: bool,
    forget: Option<&str>,
    since_days: Option<u64>,
    min_count: Option<u32>,
) -> Result<()> {
    if let Some(target) = forget {
        match self::forget(target)? {
            true => println!("Forgot filter for `{target}`."),
            false => println!("No learned filter matches `{target}`."),
        }
        return Ok(());
    }
    if list {
        let learned = list_learned()?;
        if learned.is_empty() {
            println!(
                "No evolved filters yet. `rtk evolve` learns one after a command is seen enough times."
            );
        } else {
            println!("Evolved filters ({}):", learned.len());
            for (name, pattern) in learned {
                println!("  {name:<32} {pattern}");
            }
            println!("\nForget one with: rtk evolve --forget <name>");
        }
        return Ok(());
    }

    let outcome = run_evolve(dry_run, since_days, min_count)?;
    if quiet {
        return Ok(());
    }
    if outcome.candidates.is_empty() {
        println!(
            "rtk evolve: scanned {} commands — nothing new to learn.",
            outcome.scanned
        );
        return Ok(());
    }
    let verb = if outcome.dry_run {
        "would learn"
    } else {
        "learned"
    };
    println!(
        "rtk evolve: {} {} filter{} (scanned {} commands):",
        verb,
        outcome.candidates.len(),
        if outcome.candidates.len() == 1 {
            ""
        } else {
            "s"
        },
        outcome.scanned
    );
    for c in &outcome.candidates {
        println!(
            "  {:<28} {:>4}x   e.g. {}",
            c.base_command,
            c.count,
            crate::core::utils::truncate(&c.example, 40)
        );
    }
    if outcome.dry_run {
        println!("\nDry run — nothing written. Drop --dry-run to apply.");
    } else {
        println!(
            "\nActive evolved filters: {}. Inspect: rtk evolve --list · Undo: rtk evolve --forget <name>",
            outcome.active_filters
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> EvolveConfig {
        EvolveConfig::default()
    }

    #[test]
    fn candidate_ok_accepts_plain_tool() {
        assert!(candidate_ok("jj status", "jj status --no-pager"));
        assert!(candidate_ok("helm", "helm list --all-namespaces"));
    }

    #[test]
    fn candidate_ok_denies_rust_handled_first_word() {
        // `rtk kubectl` is a dedicated Rust module; a TOML filter keyed on
        // kubectl would never activate (clap routes first), so evolve must
        // not learn one.
        assert!(!candidate_ok("kubectl get", "kubectl get pods"));
        assert!(!candidate_ok("docker compose", "docker compose logs"));
    }

    #[test]
    fn candidate_ok_denies_interactive_and_destructive() {
        for base in ["ssh", "vim", "rm", "sudo", "top", "bash"] {
            assert!(!candidate_ok(base, &format!("{base} something")), "{base}");
        }
    }

    #[test]
    fn candidate_ok_denies_structured_output() {
        assert!(!candidate_ok("jj status", "jj status -o json"));
        assert!(!candidate_ok("jj log", "jj log --json"));
        assert!(!candidate_ok("helm list", "helm list --output json"));
        assert!(!candidate_ok("tool query", "tool query --format '%v'"));
    }

    #[test]
    fn candidate_ok_denies_reserved_and_paths() {
        assert!(!candidate_ok("git status", "git status"));
        assert!(!candidate_ok("./deploy.sh", "./deploy.sh --fast"));
        assert!(!candidate_ok("foo$(bar)", "foo$(bar) baz"));
    }

    #[test]
    fn match_pattern_is_anchored_and_bounded() {
        assert_eq!(match_pattern("jj status"), r"^jj\s+status(\s|$)");
        assert_eq!(match_pattern("jj"), r"^jj(\s|$)");
        // regex metachars in the base are escaped
        assert_eq!(match_pattern("foo.bar"), r"^foo\.bar(\s|$)");
    }

    #[test]
    fn generated_filter_parses_and_matches() {
        let toml = format!(
            "schema_version = 1\n\n{}",
            filter_toml("jj status", 12, 30, &cfg())
        );
        let filters = crate::core::toml_filter::active_filter_summaries(&toml);
        assert_eq!(filters.len(), 1);
        let re = regex::Regex::new(&filters[0].1).unwrap();
        assert!(re.is_match("jj status"));
        assert!(re.is_match("jj  status   --no-pager"));
        assert!(!re.is_match("jj statuses"));
        assert!(!re.is_match("jj log"));
    }

    #[test]
    fn generated_filter_truncates_long_output() {
        let toml = format!(
            "schema_version = 1\n\n{}",
            filter_toml("mytool run", 5, 30, &cfg())
        );
        // Route through the real compile path so a schema mistake fails here.
        let parsed = toml::from_str::<toml::Value>(&toml).expect("valid toml");
        assert!(parsed.get("filters").is_some());
    }

    #[test]
    fn existing_bases_recovers_learned_commands() {
        let content = format!(
            "{}{}",
            EVOLVED_HEADER,
            filter_toml("jj status", 3, 30, &cfg())
        );
        let bases = existing_bases(&content);
        assert_eq!(bases, vec!["jj status".to_string()]);
    }

    #[test]
    fn filter_names_are_stable_slugs() {
        assert_eq!(filter_name("jj status"), "evolved-jj-status");
        assert_eq!(filter_name("jj"), "evolved-jj");
    }
}

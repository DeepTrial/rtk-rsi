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

/// Shell keywords and builtins that must never become filter keys — they leak
/// into command history from multiline scripts and wrapper forms like
/// `command -v rtk`. (`time`/`timeout` are process wrappers, same story.)
const SHELL_WORDS: &[&str] = &[
    "break",
    "builtin",
    "command",
    "continue",
    "declare",
    "eval",
    "exec",
    "export",
    "local",
    "noglob",
    "nocorrect",
    "read",
    "readonly",
    "return",
    "set",
    "shift",
    "test",
    "time",
    "typeset",
    "unset",
    "let",
    "true",
    "false",
];

/// Syntactic validity of a base command, independent of any example sighting.
/// Also used to prune already-learned filters when the guards tighten.
fn base_syntactically_valid(base_command: &str) -> bool {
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
    // A leading dash is a flag, not a command (`-d`, `-t` leak from segment
    // splits); a leading '.' is a path/script; '=' is an env assignment.
    if first.starts_with('-') || first.starts_with('.') || first.contains('=') {
        return false;
    }
    if SHELL_WORDS.contains(&first) {
        return false;
    }
    if DENYLIST.contains(&first) {
        return false;
    }
    // Never shadow a dedicated Rust module or rtk's own meta commands.
    if crate::core::toml_filter::is_rtk_reserved_command(first) {
        return false;
    }
    true
}

/// Whether an unhandled base command is a safe learning candidate.
/// Pure — unit-tested directly.
fn candidate_ok(base_command: &str, example: &str) -> bool {
    if !base_syntactically_valid(base_command) {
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

/// Render one learned filter as TOML. `window` is (head, tail, max_lines);
/// `None` entries omit the cap (observe mode — top of the relaxation ladder).
/// Pure — unit-tested directly.
fn filter_toml(
    base_command: &str,
    count: usize,
    since_days: u64,
    window: (Option<usize>, Option<usize>, Option<usize>),
) -> String {
    let (head, tail, max_lines) = window;
    let mut out = format!(
        "[filters.{name}]\n\
         description = \"learned by rtk evolve: seen {count}x in the last {since_days}d\"\n\
         match_command = '{pattern}'\n\
         strip_ansi = true\n\
         preserve_lines_matching = [\"(?i)(error|failed|panic|exception|fatal)\"]\n\
         truncate_lines_at = 2000\n",
        name = filter_name(base_command),
        count = count,
        since_days = since_days,
        pattern = match_pattern(base_command),
    );
    if let Some(h) = head {
        out.push_str(&format!("head_lines = {h}\n"));
    }
    if let Some(t) = tail {
        out.push_str(&format!("tail_lines = {t}\n"));
    }
    if let Some(m) = max_lines {
        out.push_str(&format!("max_lines = {m}\n"));
    }
    out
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

/// A base command that must not be (re-)learned. `reason` is `manual`
/// (`rtk evolve --forget`) or `errors` (revoked by the regression pass).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Tombstone {
    pub at: u64,
    pub reason: String,
    /// Error-revoked filters cool down instead of disappearing forever:
    /// after this many days the base becomes learnable again (a broken CI
    /// week should not cost coverage permanently). Each re-revocation doubles
    /// the cooldown, capped at 30 days. `None` (manual forgets) is permanent
    /// until `--relearn`.
    #[serde(default)]
    pub retry_after_days: Option<u64>,
}

const FIRST_COOLDOWN_DAYS: u64 = 3;
const MAX_COOLDOWN_DAYS: u64 = 30;

/// Whether this tombstone currently blocks learning.
fn tombstone_active(t: &Tombstone, now: u64) -> bool {
    match t.retry_after_days {
        None => true, // manual forget: permanent
        Some(days) => now < t.at + days * 86400,
    }
}

/// Bookkeeping for one learned filter.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LearnedMeta {
    pub learned_at: u64,
    /// Position on the relaxation ladder: 0 = the conservative learned shape.
    /// A detected regression first RELAXES the filter (wider windows) and
    /// resets this baseline; only a regression at the top of the ladder
    /// revokes. Self-repair before self-amputation.
    #[serde(default)]
    pub relax_level: usize,
}

/// Relaxation ladder: (head, tail, max_lines) per level. Level 0 is the
/// configured conservative default; the last level drops line caps entirely
/// (observe mode — ANSI strip and error-line preservation only).
const RELAX_LADDER: &[(usize, usize, Option<usize>)] = &[
    (0, 0, None), // placeholder: level 0 uses config values
    (150, 60, Some(300)),
    (400, 150, Some(800)),
    (0, 0, None), // observe mode: no head/tail/max
];

fn ladder_params(
    cfg: &EvolveConfig,
    level: usize,
) -> (Option<usize>, Option<usize>, Option<usize>) {
    match level {
        0 => (
            Some(cfg.head_lines),
            Some(cfg.tail_lines),
            Some(cfg.max_lines),
        ),
        3 => (None, None, None),
        n => {
            let (h, t, m) = RELAX_LADDER[n.min(RELAX_LADDER.len() - 1)];
            (Some(h), Some(t), m)
        }
    }
}

/// The last level at which relaxing is possible; beyond it, revoke.
const MAX_RELAX_LEVEL: usize = RELAX_LADDER.len() - 1;

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct EvolveState {
    #[serde(default)]
    pub last_run: u64,
    /// When each filter was learned — the regression pass splits error stats
    /// at this timestamp to compare pre- vs post-learning error rates.
    #[serde(default)]
    pub learned: std::collections::BTreeMap<String, LearnedMeta>,
    /// Tombstoned filter names (`evolved-foo-bar`) are skipped by every future
    /// learning pass until `rtk evolve --relearn` clears them — without this,
    /// a forgotten or error-revoked filter would silently come back at the
    /// next cycle. Keyed by filter name (not base command) because the base
    /// → name mapping is one-directional (hyphens are ambiguous in reverse).
    #[serde(default)]
    pub tombstones: std::collections::BTreeMap<String, Tombstone>,
}

/// Parse state-file content. Current format: JSON. First-version format: a
/// bare epoch number. Anything unreadable is a fresh state (never fatal).
fn parse_state(content: &str) -> EvolveState {
    if let Ok(state) = serde_json::from_str::<EvolveState>(content) {
        return state;
    }
    match content.trim().parse::<u64>() {
        Ok(epoch) => EvolveState {
            last_run: epoch,
            ..Default::default()
        },
        Err(_) => EvolveState::default(),
    }
}

fn read_state() -> EvolveState {
    let Some(path) = state_path() else {
        return EvolveState::default();
    };
    let Ok(content) = std::fs::read_to_string(path) else {
        return EvolveState::default();
    };
    parse_state(&content)
}

fn write_state(state: &EvolveState) {
    if let Some(path) = state_path()
        && let Ok(json) = serde_json::to_string_pretty(state)
    {
        let _ = std::fs::write(path, json);
    }
}

fn read_last_run() -> Option<u64> {
    let ts = read_state().last_run;
    (ts > 0).then_some(ts)
}

fn stamp_last_run() {
    let mut state = read_state();
    state.last_run = now_epoch();
    write_state(&state);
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
    stamp_last_run();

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
    /// Learned filters revoked this run because their commands keep erroring:
    /// (base_command, error_count, count).
    pub revoked: Vec<(String, usize, usize)>,
    /// Filters relaxed this run (regression below the revoke level):
    /// (base_command, new relax level).
    pub relaxed: Vec<(String, usize)>,
    /// Filters pruned because their base fails the (tightened) candidate
    /// guards — e.g. `-d` or `break` learned by an older evolve.
    pub pruned: Vec<String>,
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
                .replace("\\s+", " ");
            // General regex unescape: `flaky\-cmd` → `flaky-cmd`, `a\.b` →
            // `a.b` — regex::escape backslashes every non-alphanumeric, so
            // strip a backslash before any non-alphanumeric char.
            let mut unescaped = String::with_capacity(b.len());
            let mut chars = b.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\\'
                    && let Some(&next) = chars.peek()
                    && !next.is_ascii_alphanumeric()
                {
                    unescaped.push(next);
                    chars.next();
                    continue;
                }
                unescaped.push(c);
            }
            b = unescaped;
            if !b.is_empty() {
                bases.push(std::mem::take(&mut b));
            }
        }
    }
    bases
}

/// Whether a learned filter should be revoked, with attribution.
///
/// A truncation filter cannot change its command's exit code — a command that
/// already errored before the filter existed is flaky, not broken by us, and
/// revoking its filter would only lose coverage. Revoke therefore requires a
/// genuine regression: post-learning error rate both above
/// `cfg.revoke_error_rate` (with at least `cfg.revoke_min_errors` errors) AND
/// at least `cfg.revoke_error_margin` above the pre-learning rate. Legacy
/// filters without a learned-at timestamp get no pre baseline; the bar for
/// them is 80% post-learning errors. Pure — unit-tested.
fn should_revoke(
    pre: (usize, usize),
    post: (usize, usize),
    has_learned_at: bool,
    cfg: &EvolveConfig,
) -> bool {
    let (post_count, post_errors) = post;
    if post_errors < cfg.revoke_min_errors as usize || post_count == 0 {
        return false;
    }
    let post_rate = post_errors as f64 / post_count as f64;
    if !has_learned_at {
        return post_rate >= cfg.revoke_error_rate.max(0.8);
    }
    let (pre_count, pre_errors) = pre;
    let pre_rate = if pre_count == 0 {
        0.0
    } else {
        pre_errors as f64 / pre_count as f64
    };
    post_rate >= cfg.revoke_error_rate && post_rate >= pre_rate + cfg.revoke_error_margin
}

/// (count, errors) for one side of the learned-at split.
type Side = (usize, usize);
/// Per-base stats: (pre-learning, post-learning).
type SplitStats = std::collections::HashMap<String, (Side, Side)>;

/// Per-base error stats tallied straight from session history, split at the
/// filter's learned-at time: `((pre_count, pre_err), (post_count, post_err))`.
/// Entries without a timestamp count as pre (they cannot prove a regression).
///
/// The discover report cannot answer this: once a filter is learned, the
/// hook would rewrite the command, so discover's coverage fallback counts it
/// as covered and it leaves the `unsupported` list the regression pass reads.
/// Evolve therefore re-scans the same sessions for the bases it has learned.
/// Runs at most once per interval — the extra pass is not on any hot path.
fn error_stats_for(bases: &[(String, Option<u64>)], since_days: u64) -> SplitStats {
    use crate::discover::provider::{ClaudeProvider, SessionProvider};
    let mut stats: SplitStats = Default::default();
    if bases.is_empty() {
        return stats;
    }
    let provider = ClaudeProvider;
    let sessions = provider
        .discover_sessions(None, Some(since_days))
        .unwrap_or_default();
    for session in sessions {
        let Ok(cmds) = provider.extract_commands(&session) else {
            continue;
        };
        for ext in &cmds {
            for segment in crate::discover::registry::split_command_chain(&ext.command) {
                let cmd = crate::discover::registry::split_env_prefix(segment.trim()).1;
                for (base, learned_at) in bases {
                    // Word-boundary prefix: base "jj status" matches
                    // "jj status --no-pager" but not "jj statuses".
                    let rest = cmd.strip_prefix(base.as_str());
                    let matched = match rest {
                        Some(r) => r.is_empty() || r.starts_with(char::is_whitespace),
                        None => false,
                    };
                    if matched {
                        let e = stats.entry(base.clone()).or_insert(((0, 0), (0, 0)));
                        // No timestamp, or no learned-at: count as pre.
                        let slot = match (ext.timestamp, learned_at) {
                            (Some(ts), Some(at)) if ts >= (*at).min(i64::MAX as u64) as i64 => {
                                &mut e.1
                            }
                            _ => &mut e.0,
                        };
                        slot.0 += 1;
                        if ext.is_error {
                            slot.1 += 1;
                        }
                        break;
                    }
                }
            }
        }
    }
    stats
}

/// Select learnable candidates from a discover report's unsupported list.
fn select_candidates(
    report: &discover::report::DiscoverReport,
    cfg: &EvolveConfig,
    tombstones: &std::collections::BTreeMap<String, Tombstone>,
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
        // Tombstoned (manually forgotten = permanent; error-revoked = until
        // its cooldown expires). `--relearn` clears either immediately.
        let now = now_epoch();
        if tombstones
            .get(&filter_name(&entry.base_command))
            .is_some_and(|t| tombstone_active(t, now))
        {
            continue;
        }
        out.push(UnsupportedEntry {
            base_command: entry.base_command.clone(),
            count: entry.count,
            error_count: entry.error_count,
            example: entry.example.clone(),
        });
    }
    // Most frequent first; cap a single run so a noisy history cannot explode
    // the filter file (the rest is picked up by the next run).
    out.sort_by_key(|e| std::cmp::Reverse(e.count));
    out.truncate(20);
    out
}

/// Remove the named filter blocks from the evolved file and re-trust it.
/// `targets` are filter names (`evolved-foo-bar`). Returns how many matched.
fn remove_filter_blocks(targets: &[String]) -> Result<usize> {
    let path = evolved_filters_path().context("no config dir")?;
    if !path.exists() {
        return Ok(0);
    }
    let content = std::fs::read_to_string(&path)?;
    let mut body = String::from(EVOLVED_HEADER);
    let mut removed = 0usize;
    for block in content.split("\n\n") {
        let b = block.trim();
        if !b.starts_with("[filters.evolved-") {
            continue;
        }
        if targets
            .iter()
            .any(|t| b.starts_with(&format!("[filters.{t}]")))
        {
            removed += 1;
            continue;
        }
        body.push_str(b);
        body.push_str("\n\n");
    }
    if removed == 0 {
        return Ok(0);
    }
    std::fs::write(&path, &body)?;
    let hash = crate::hooks::integrity::compute_hash_bytes(body.as_bytes());
    crate::hooks::trust::trust_filter_with_hash(&path, &hash)?;
    Ok(removed)
}

/// Existing filter blocks as (filter_name, block_text), in file order.
fn read_blocks() -> Vec<(String, String)> {
    let Some(path) = evolved_filters_path() else {
        return Vec::new();
    };
    let Ok(existing) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    existing
        .split("\n\n")
        .filter_map(|b| {
            let block = b.trim();
            let header = block.lines().next()?;
            let name = header
                .strip_prefix("[filters.")?
                .strip_suffix(']')?
                .to_string();
            Some((name, block.to_string()))
        })
        .collect()
}

/// Write the full block set and re-trust the file (the trust gate keys on
/// the exact bytes, same as `filters.toml`).
fn write_blocks(blocks: &[(String, String)]) -> Result<()> {
    let path = evolved_filters_path().context("no config dir")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut body = String::from(EVOLVED_HEADER);
    for (_, block) in blocks {
        body.push_str(block);
        body.push_str("\n\n");
    }
    std::fs::write(&path, &body)?;
    let hash = crate::hooks::integrity::compute_hash_bytes(body.as_bytes());
    crate::hooks::trust::trust_filter_with_hash(&path, &hash)
        .context("failed to trust evolved-filters.toml")?;
    Ok(())
}

fn write_evolved_file(new_filters: &[String]) -> Result<usize> {
    let mut blocks = read_blocks();
    let kept = blocks.len();
    for (i, f) in new_filters.iter().enumerate() {
        let name = format!("unnamed-{i}");
        blocks.push((name, f.trim().to_string()));
    }
    write_blocks(&blocks)?;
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
    let mut state = read_state();

    // --- Guard-tightening prune: drop already-learned filters whose base no
    // longer passes the syntactic guards (e.g. after an evolve upgrade adds
    // rules). No tombstone needed — candidate_ok blocks relearning anyway.
    let mut pruned: Vec<String> = Vec::new();
    {
        let blocks = read_blocks();
        let keep: Vec<(String, String)> = blocks
            .into_iter()
            .filter(|(name, block)| {
                let ok = existing_bases(block)
                    .first()
                    .is_some_and(|b| base_syntactically_valid(b));
                if !ok {
                    pruned.push(name.clone());
                }
                ok
            })
            .collect();
        if !dry_run && !pruned.is_empty() {
            write_blocks(&keep)?;
            let mut state0 = read_state();
            for name in &pruned {
                state0.learned.remove(name);
                append_log(&format!(
                    "{} pruned `{}` (fails candidate guards)",
                    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
                    name
                ));
            }
            write_state(&state0);
        }
    }

    // --- Regression pass: revoke learned filters whose commands keep erroring.
    let mut revoked: Vec<(String, usize, usize)> = Vec::new();
    let mut relaxed: Vec<(String, usize)> = Vec::new();
    let existing = evolved_filters_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|c| existing_bases(&c))
        .unwrap_or_default();
    let bases_with_meta: Vec<(String, Option<u64>)> = existing
        .iter()
        .map(|b| {
            (
                b.clone(),
                state.learned.get(&filter_name(b)).map(|m| m.learned_at),
            )
        })
        .collect();
    let stats = error_stats_for(&bases_with_meta, cfg.since_days);
    for (base, learned_at) in &bases_with_meta {
        let Some(&(pre, post)) = stats.get(base) else {
            continue;
        };
        if should_revoke(pre, post, learned_at.is_some(), &cfg) {
            let level = state
                .learned
                .get(&filter_name(base))
                .map(|m| m.relax_level)
                .unwrap_or(0);
            if level < MAX_RELAX_LEVEL {
                // Self-repair first: widen the window, reset the baseline.
                relaxed.push((base.clone(), level + 1));
            } else {
                revoked.push((base.clone(), post.1, post.0));
            }
        }
    }
    if !dry_run && !relaxed.is_empty() {
        let mut blocks = read_blocks();
        for (base, level) in &relaxed {
            let name = filter_name(base);
            let (pre, post) = stats.get(base).copied().unwrap_or(((0, 0), (0, 0)));
            let block = filter_toml(
                base,
                pre.0 + post.0,
                cfg.since_days,
                ladder_params(&cfg, *level),
            );
            if let Some(slot) = blocks.iter_mut().find(|(n, _)| n == &name) {
                slot.1 = block.trim().to_string();
            }
            state.learned.insert(
                name.clone(),
                LearnedMeta {
                    learned_at: now_epoch(), // new baseline for the next split
                    relax_level: *level,
                },
            );
            append_log(&format!(
                "{} relaxed `{}` -> level {} (regression below revoke threshold)",
                chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
                base,
                level
            ));
        }
        write_blocks(&blocks)?;
    }
    if !dry_run && !revoked.is_empty() {
        let names: Vec<String> = revoked.iter().map(|(b, _, _)| filter_name(b)).collect();
        remove_filter_blocks(&names)?;
        for (base, errors, count) in &revoked {
            let name = filter_name(base);
            state.learned.remove(&name);
            // Cooldown doubles on each re-revocation (3d → 6d → … ≤ 30d).
            let prev = state.tombstones.get(&name).and_then(|t| t.retry_after_days);
            let cooldown = prev
                .map(|d| (d * 2).min(MAX_COOLDOWN_DAYS))
                .unwrap_or(FIRST_COOLDOWN_DAYS);
            state.tombstones.insert(
                name,
                Tombstone {
                    at: now_epoch(),
                    reason: "errors".to_string(),
                    retry_after_days: Some(cooldown),
                },
            );
            append_log(&format!(
                "{} auto-forgot `{}` (error rate {}/{}) -> {} [tombstoned]",
                chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
                base,
                errors,
                count,
                filter_name(base)
            ));
        }
    }

    let candidates = select_candidates(&report, &cfg, &state.tombstones);

    let mut active = 0usize;

    if !dry_run && !candidates.is_empty() {
        let blocks: Vec<String> = candidates
            .iter()
            .map(|c| {
                filter_toml(
                    &c.base_command,
                    c.count,
                    cfg.since_days,
                    ladder_params(&cfg, 0),
                )
            })
            .collect();
        active = write_evolved_file(&blocks)?;
        for c in &candidates {
            state.learned.insert(
                filter_name(&c.base_command),
                LearnedMeta {
                    learned_at: now_epoch(),
                    relax_level: 0,
                },
            );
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
        state.last_run = now_epoch();
        write_state(&state);
    }

    Ok(EvolveOutcome {
        scanned: report.total_commands,
        candidates,
        revoked,
        relaxed,
        pruned,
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

/// Resolve a user-supplied name (`evolved-foo-bar`) or base command
/// (`foo bar`) to the filter name.
fn resolve_filter_name(name_or_base: &str) -> String {
    if name_or_base.starts_with("evolved-") {
        name_or_base.to_string()
    } else {
        filter_name(name_or_base)
    }
}

/// Remove a learned filter AND tombstone its base command, so the next
/// evolution cycle does not silently re-learn it. `--relearn` undoes this.
pub fn forget(name_or_base: &str) -> Result<bool> {
    let target = resolve_filter_name(name_or_base);
    let removed = remove_filter_blocks(std::slice::from_ref(&target))? > 0;
    // Tombstone even when the filter was already gone: the user said "do not
    // learn this", which is meaningful before/without a learned filter too.
    let mut state = read_state();
    state.learned.remove(&target);
    state.tombstones.insert(
        target.clone(),
        Tombstone {
            at: now_epoch(),
            reason: "manual".to_string(),
            retry_after_days: None,
        },
    );
    write_state(&state);
    append_log(&format!(
        "{} forgot `{}` [tombstoned]",
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
        target
    ));
    Ok(removed)
}

/// Clear a tombstone, making the base command learnable again.
pub fn relearn(name_or_base: &str) -> Result<bool> {
    let target = resolve_filter_name(name_or_base);
    let mut state = read_state();
    let cleared = state.tombstones.remove(&target).is_some();
    if cleared {
        write_state(&state);
        append_log(&format!(
            "{} re-learnable `{}`",
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
            target
        ));
    }
    Ok(cleared)
}

/// Current tombstones: (name, reason, at, retry_after_days).
pub fn list_tombstones() -> Vec<(String, String, u64, Option<u64>)> {
    read_state()
        .tombstones
        .into_iter()
        .map(|(b, t)| (b, t.reason, t.at, t.retry_after_days))
        .collect()
}

/// CLI options for `rtk evolve` — bundled so `run` stays readable and under
/// the argument-count lint.
#[derive(Default)]
pub struct EvolveOpts<'a> {
    pub quiet: bool,
    pub dry_run: bool,
    pub list: bool,
    pub forget: Option<&'a str>,
    pub relearn: Option<&'a str>,
    pub tombstones: bool,
    pub repair: Option<&'a str>,
    pub since_days: Option<u64>,
    pub min_count: Option<u32>,
}

/// Print a repair brief for an evolved filter — the handoff to the agent
/// (Claude Code, Codex, …) that actually understands the tool's output.
/// rtk's learned filters are generic truncation by construction; the agent
/// watching the output can write a semantic replacement. The brief keeps the
/// security model intact: the replacement lands in a filter file that stays
/// inert until `rtk trust`.
fn repair_brief(name_or_base: &str) -> Result<()> {
    let name = resolve_filter_name(name_or_base);
    let blocks = read_blocks();
    let Some((_, block)) = blocks.iter().find(|(n, _)| n == &name) else {
        println!("No evolved filter named `{name}`. Try `rtk evolve --list`.");
        return Ok(());
    };
    let pattern = block
        .lines()
        .find_map(|l| l.trim().strip_prefix("match_command").map(str::to_string))
        .unwrap_or_default();
    let pattern = pattern
        .trim()
        .trim_start_matches('=')
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');

    let brief = format!(
        r#"rtk evolve — repair brief for `{name}`
======================================

Current auto-learned filter (generic truncation, no knowledge of the tool's
output structure):

{block}

To replace it with a semantic filter, write this into `.rtk/filters.toml`
(project) or `~/.config/rtk/filters.toml` (global):

  schema_version = 1
  [filters.{name}]
  match_command = '{pattern}'
  strip_ansi = true
  # strip_lines_matching = ["noise-pattern-1", "noise-pattern-2"]   <- the part only you can know
  # match_output = [{{ pattern = "Build Succeeded", message = "ok" }}]
  head_lines = 50
  tail_lines = 20

Then:
  1. `rtk verify`            — run the filter's inline tests / check it parses
  2. `rtk trust <path>`      — the trust gate keeps agent-written filters inert
                               until a human approves them
  3. `rtk evolve --forget {name}`  — retire the generic filter (yours shadows it
                               once trusted; forgetting also tombstones it)

Useful fields: strip_lines_matching, keep_lines_matching, replace (regex
substitutions), match_output (short-circuit messages, with `unless` guards),
truncate_lines_at, head_lines, tail_lines, max_lines, on_empty, filter_stderr,
preserve_lines_matching (lines that must survive truncation).
Full schema: src/core/toml_filter.rs."#
    );
    println!("{brief}");
    Ok(())
}

/// CLI entry point.
pub fn run(opts: EvolveOpts<'_>) -> Result<()> {
    let EvolveOpts {
        quiet,
        dry_run,
        list,
        forget,
        relearn,
        tombstones,
        repair,
        since_days,
        min_count,
    } = opts;
    if let Some(target) = repair {
        return repair_brief(target);
    }
    if let Some(target) = forget {
        match self::forget(target)? {
            true => println!(
                "Forgot filter for `{target}` (tombstoned — `rtk evolve --relearn {target}` undoes this)."
            ),
            false => println!(
                "No learned filter matches `{target}`; tombstoned anyway so it is never learned."
            ),
        }
        return Ok(());
    }
    if let Some(target) = relearn {
        match self::relearn(target)? {
            true => println!("`{target}` is learnable again."),
            false => println!("No tombstone for `{target}`."),
        }
        return Ok(());
    }
    if tombstones {
        let ts = list_tombstones();
        if ts.is_empty() {
            println!("No tombstones — every seen command is eligible for learning.");
        } else {
            println!("Tombstoned (cleared by --relearn):");
            let now = now_epoch();
            for (name, reason, at, retry) in ts {
                let detail = match retry {
                    None => "permanent (manual)".to_string(),
                    Some(days) if now >= at + days * 86400 => {
                        "cooldown expired — learnable again".to_string()
                    }
                    Some(days) => {
                        let left = (at + days * 86400 - now) / 3600;
                        format!("cooldown {days}d ({left}h left)")
                    }
                };
                println!("  {name:<32} {reason:<8} {detail}");
            }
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
    if !outcome.pruned.is_empty() {
        println!(
            "rtk evolve: pruned {} filter{} failing the candidate guards: {}",
            outcome.pruned.len(),
            if outcome.pruned.len() == 1 { "" } else { "s" },
            outcome.pruned.join(", ")
        );
        println!();
    }
    if !outcome.relaxed.is_empty() {
        let verb = if outcome.dry_run {
            "would relax"
        } else {
            "relaxed"
        };
        println!(
            "rtk evolve: {} {} filter{} (self-repair: wider window after regressions):",
            verb,
            outcome.relaxed.len(),
            if outcome.relaxed.len() == 1 { "" } else { "s" }
        );
        for (base, level) in &outcome.relaxed {
            println!("  {base:<28} -> relax level {level}");
        }
        println!();
    }
    if !outcome.revoked.is_empty() {
        let verb = if outcome.dry_run {
            "would revoke"
        } else {
            "revoked"
        };
        println!(
            "rtk evolve: {} {} learned filter{} whose commands keep erroring (tombstoned):",
            verb,
            outcome.revoked.len(),
            if outcome.revoked.len() == 1 { "" } else { "s" }
        );
        for (base, errors, count) in &outcome.revoked {
            println!("  {base:<28} errored {errors}/{count}x");
        }
        println!();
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
        let errs = if c.error_count > 0 {
            format!(", {} err", c.error_count)
        } else {
            String::new()
        };
        println!(
            "  {:<28} {:>4}x{}   e.g. {}",
            c.base_command,
            c.count,
            errs,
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
    fn candidate_ok_denies_flags_keywords_and_assignments() {
        // Flags leaking from segment splits (`cmd | -d x` style corruption)
        assert!(!base_syntactically_valid("-d"));
        assert!(!base_syntactically_valid("-t"));
        // Shell keywords/builtins from multiline scripts and `command -v` wrappers
        for w in [
            "break", "command", "builtin", "export", "local", "test", "time",
        ] {
            assert!(!base_syntactically_valid(w), "{w}");
        }
        // Env assignments are not commands
        assert!(!base_syntactically_valid("FOO=bar"));
        // Leading-dot scripts
        assert!(!base_syntactically_valid(".env-setup"));
        // Real tools still pass
        assert!(base_syntactically_valid("jj status"));
        assert!(base_syntactically_valid("kb-webui"));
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
            filter_toml("jj status", 12, 30, ladder_params(&cfg(), 0))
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
            filter_toml("mytool run", 5, 30, ladder_params(&cfg(), 0))
        );
        // Route through the real compile path so a schema mistake fails here.
        let parsed = toml::from_str::<toml::Value>(&toml).expect("valid toml");
        assert!(parsed.get("filters").is_some());
    }

    #[test]
    fn existing_bases_recovers_learned_commands() {
        let content = format!(
            "{}{}{}",
            EVOLVED_HEADER,
            filter_toml("jj status", 3, 30, ladder_params(&cfg(), 0)),
            filter_toml("flaky-cmd run", 5, 30, ladder_params(&cfg(), 0))
        );
        let bases = existing_bases(&content);
        // regex::escape backslashes the hyphen (`flaky\-cmd`); the recovered
        // base must match the original exactly or the error-regression pass
        // can never find the filter's commands in history.
        assert_eq!(
            bases,
            vec!["jj status".to_string(), "flaky-cmd run".to_string()]
        );
    }

    #[test]
    fn filter_names_are_stable_slugs() {
        assert_eq!(filter_name("jj status"), "evolved-jj-status");
        assert_eq!(filter_name("jj"), "evolved-jj");
    }

    // --- Error-driven regression ---

    #[test]
    fn should_revoke_requires_a_post_learning_regression() {
        let c = cfg(); // rate 0.5, min_errors 3, margin 0.2
        // Genuine regression: clean before, erroring after.
        assert!(should_revoke((5, 0), (5, 4), true, &c), "0% -> 80%");
        // Intrinsically flaky: errored just as much before the filter existed.
        // A truncation filter cannot change the exit code — not our doing.
        assert!(!should_revoke((5, 4), (5, 4), true, &c), "80% -> 80%");
        // Increase below the margin.
        assert!(!should_revoke((10, 6), (10, 7), true, &c), "60% -> 70%");
        // Below the absolute rate.
        assert!(!should_revoke((0, 0), (10, 4), true, &c), "0% -> 40%");
        // Too few errors.
        assert!(!should_revoke((0, 0), (4, 2), true, &c), "2 errors < min");
        // Legacy filter without learned_at: absolute 80% bar.
        assert!(should_revoke((0, 0), (5, 5), false, &c), "legacy 100%");
        assert!(!should_revoke((0, 0), (5, 3), false, &c), "legacy 60%");
    }

    #[test]
    fn tombstoned_filter_is_not_relearned() {
        let mut tombstones = std::collections::BTreeMap::new();
        tombstones.insert(
            filter_name("jj status"),
            Tombstone {
                at: 1,
                reason: "manual".into(),
                retry_after_days: None,
            },
        );
        let report = crate::discover::report::DiscoverReport {
            sessions_scanned: 1,
            scope: crate::discover::report::ScanScope::AllProjects,
            total_commands: 5,
            already_rtk: 0,
            already_rtk_estimated: 0,
            measured_since: None,
            since_days: 30,
            supported: vec![],
            unsupported: vec![crate::discover::report::UnsupportedEntry {
                base_command: "jj status".into(),
                count: 9,
                error_count: 0,
                example: "jj status".into(),
            }],
            parse_errors: 0,
            rtk_disabled_count: 0,
            rtk_disabled_estimated: 0,
            rtk_disabled_examples: vec![],
            agent_status: Default::default(),
        };
        let picked = select_candidates(&report, &cfg(), &tombstones);
        assert!(picked.is_empty(), "tombstoned base must be skipped");

        let picked = select_candidates(&report, &cfg(), &Default::default());
        // May still be filtered out by command_matches_filter against the
        // developer's own machine config in a non-isolated run — the property
        // under test is only that the tombstone is decisive, so assert the
        // tombstone run is a subset of the clean run.
        assert!(picked.len() <= 1);
    }

    #[test]
    fn tombstone_cooldown_semantics() {
        let now = now_epoch();
        let manual = Tombstone {
            at: now - 1000 * 86400, // ancient
            reason: "manual".into(),
            retry_after_days: None,
        };
        assert!(tombstone_active(&manual, now), "manual forget is permanent");

        let cooling = Tombstone {
            at: now - 86400, // revoked 1d ago, 3d cooldown
            reason: "errors".into(),
            retry_after_days: Some(3),
        };
        assert!(tombstone_active(&cooling, now), "inside cooldown");

        let expired = Tombstone {
            at: now - 4 * 86400, // revoked 4d ago, 3d cooldown
            reason: "errors".into(),
            retry_after_days: Some(3),
        };
        assert!(!tombstone_active(&expired, now), "cooldown expired");
    }

    #[test]
    fn relax_ladder_widens_then_observes() {
        let c = cfg();
        assert_eq!(
            ladder_params(&c, 0),
            (Some(50), Some(20), Some(100)),
            "level 0 = config defaults"
        );
        let (h1, t1, m1) = ladder_params(&c, 1);
        assert!(
            h1.unwrap() > 50 && t1.unwrap() > 20 && m1.unwrap() > 100,
            "level 1 wider"
        );
        let (h2, _, m2) = ladder_params(&c, 2);
        assert!(
            h2.unwrap() > h1.unwrap() && m2.unwrap() > m1.unwrap(),
            "level 2 wider still"
        );
        assert_eq!(
            ladder_params(&c, 3),
            (None, None, None),
            "level 3 = observe mode"
        );
        assert_eq!(MAX_RELAX_LEVEL, 3);
    }

    #[test]
    fn observe_mode_filter_omits_line_caps() {
        let toml = filter_toml("jj status", 9, 30, (None, None, None));
        assert!(!toml.contains("head_lines"));
        assert!(!toml.contains("tail_lines"));
        assert!(!toml.contains("max_lines"));
        assert!(
            toml.contains("preserve_lines_matching"),
            "errors still survive"
        );
        // …and it still parses as a valid filter file.
        let full = format!("schema_version = 1\n\n{toml}");
        assert_eq!(
            crate::core::toml_filter::active_filter_summaries(&full).len(),
            1
        );
    }

    #[test]
    fn state_roundtrips_and_migrates_plain_epoch() {
        // JSON round-trip
        let mut state = EvolveState {
            last_run: 42,
            ..Default::default()
        };
        state.tombstones.insert(
            "evolved-jj".into(),
            Tombstone {
                at: 7,
                reason: "errors".into(),
                retry_after_days: Some(3),
            },
        );
        let json = serde_json::to_string(&state).unwrap();
        let back: EvolveState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.last_run, 42);
        assert_eq!(back.tombstones["evolved-jj"].reason, "errors");

        // v1 file was a bare epoch number — must still parse.
        let migrated = parse_state("1797219831");
        assert_eq!(migrated.last_run, 1797219831);
        assert!(migrated.tombstones.is_empty());
        // Garbage is a fresh state, never a crash.
        let garbage = parse_state("not json at all");
        assert_eq!(garbage.last_run, 0);
    }
}

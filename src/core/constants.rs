pub const RTK_DATA_DIR: &str = "rtk";
pub const HISTORY_DB: &str = "history.db";
pub const RECALL_DB: &str = "recall.db";
pub const CONFIG_TOML: &str = "config.toml";
pub const FILTERS_TOML: &str = "filters.toml";
/// rtk-owned filter file written by `rtk evolve` — auto-learned filters for
/// frequently used commands that no built-in rule covers. Kept separate from
/// `filters.toml` so the user's hand-edited file is never touched.
pub const EVOLVED_FILTERS_TOML: &str = "evolved-filters.toml";
/// `rtk evolve` bookkeeping: last-run timestamp for the interval trigger.
pub const EVOLVE_STATE_JSON: &str = "evolve-state.json";
/// `rtk evolve` append-only audit log of learned/forgotten filters.
pub const EVOLVE_LOG: &str = "evolve.log";
pub const PIPELINE_TOML: &str = "pipeline.toml";
pub const TRUSTED_FILTERS_JSON: &str = "trusted_filters.json";
pub const DEFAULT_HISTORY_DAYS: i64 = 90;

/// RTK-only subcommands that should never fall back to raw execution.
/// When adding a new RTK-only subcommand to `Commands`, add its clap name here.
pub const RTK_META_COMMANDS: &[&str] = &[
    "gain",
    "discover",
    "learn",
    "init",
    "config",
    "bypass",
    "proxy",
    "recall",
    "run",
    "hook",
    "hook-audit",
    "pipe",
    "cc-economics",
    "verify",
    "trust",
    "untrust",
    "session",
    "evolve",
    "rewrite",
    "telemetry",
    "smart",
    "deps",
    "json",
    "llm-proxy",
    "pipeline",
    "methods",
    "tasks",
    "plugins",
    // `test` also passes through to the POSIX binary, but a flag clap rejects on
    // it is RTK's own: `rtk test --shell` reports the error instead of running `test`.
    "test",
    "format",
    // `err` and `summary` name no real binary, and since they grew `--shell`
    // they have a flag to get wrong. Falling through would try to exec a
    // program called `err` instead of reporting the flag error (#4125 review).
    "err",
    "summary",
];

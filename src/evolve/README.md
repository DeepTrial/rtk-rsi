# evolve — auto-evolution of coverage

`rtk discover` tells the user which commands rtk does not handle. `rtk evolve`
closes the loop without user effort: periodically, in the background, it
re-scans the same history and **learns a conservative filter** for every
unhandled base command the user keeps running, so the hook starts filtering
those commands from then on. Each user's rtk converges toward *their* workflow.

## Pipeline

```
any rtk invocation
   └─ maybe_trigger()          (cheap: one state-file read)
        └─ stale > interval? ── spawn detached `rtk evolve --quiet`
                                    │
                                    ▼
                         discover::build_report(all projects)
                                    │  unsupported entries
                                    ▼
                         select_candidates()
                           · count >= evolve.min_count
                           · candidate_ok(): denylist / charset /
                             structured-output flags / pipes
                           · not already covered (rules, TOML, evolved)
                                    │
                                    ▼
                    ~/.config/rtk/evolved-filters.toml  (+ trust hash)
                                    │
                    hook: rewrite_segment_inner falls through to
                    command_matches_filter() → `rtk <cmd>` → learned filter
```

## The learned filter shape

Deliberately the most conservative form the TOML engine supports — ANSI
stripping, per-line truncation, head+tail windowing, nothing dropped by
pattern (evolve cannot know which lines of an unknown tool are noise):

```toml
[filters.evolved-jj-status]
description = "learned by rtk evolve: seen 12x in the last 30d"
match_command = "^jj\\s+status(\\s|$)"
strip_ansi = true
truncate_lines_at = 2000
head_lines = 50
tail_lines = 20
max_lines = 100
```

## Files (all under `~/.config/rtk/`)

| File | Owner | Purpose |
|---|---|---|
| `evolved-filters.toml` | rtk | learned filters; goes through the same trust gate as `filters.toml` — re-trusted after every evolve write, a hand edit silently disables it until the next run |
| `filters.toml` | user | hand-written filters; never touched by evolve |
| `evolve-state.json` | rtk | last-run epoch + tombstones (revoked/forgotten bases) |
| `evolve.log` | rtk | append-only audit log of learned/forgotten filters |

## Error-driven regression (negative feedback)

Learning is only half of evolving. Every run also audits the filters it
already shipped — **with attribution**, because a truncation filter cannot
change its command's exit code: a command that errored 80% of the time
*before* its filter existed is flaky, not broken by the filter, and revoking
it would only lose coverage for nothing.

So evolve splits each learned base's sightings at the filter's learned-at
timestamp (transcript lines carry RFC3339 timestamps) into pre/post error
rates, and revokes only a genuine regression:

- post-learning error rate ≥ `evolve.revoke_error_rate` (default 50%), and
- post-learning errors ≥ `evolve.revoke_min_errors` (default 3), and
- post rate ≥ pre rate + `evolve.revoke_error_margin` (default 0.2).

(Legacy filters without a learned-at timestamp get the stricter absolute
bar of 80% post-learning errors.)

A confirmed regression does NOT immediately revoke — the filter gets
**relaxed** first, walking a ladder that widens the window until only
observation remains:

| level | head | tail | max_lines | meaning |
|---|---|---|---|---|
| 0 | 50 | 20 | 100 | learned default (config values) |
| 1 | 150 | 60 | 300 | wider |
| 2 | 400 | 150 | 800 | wider still |
| 3 | — | — | — | observe mode: no line caps (ANSI strip + error preservation only) |

Each relaxation resets the pre/post baseline (`learned_at`), so a still-
regressing filter climbs one rung per cycle, and only a regression in
observe mode revokes. Revocation cools down rather than disappearing:
the base becomes learnable again after 3 days, doubling per re-revocation
(cap 30d). Manual `--forget` stays permanent. `--tombstones` shows each
cooldown; every transition lands in `evolve.log`.

Complementary shape fix: learned filters carry
`preserve_lines_matching = ["(?i)(error|failed|panic|exception|fatal)"]`, a
TOML-engine stage that rescues error-looking lines a head/tail cut would
drop and appends them under a marked "out of position" section — the one
mechanism by which truncation could actually hide a failure. Note:
`preserve_lines_matching` is a newer-engine field; an older rtk binary
reading this file will skip it with a parse warning.

## Guards

- **Denylist**: interactive (`vim`, `top`, `ssh`, …), destructive (`rm`, `dd`,
  `mkfs`, …), privilege (`sudo`, `su`), shells/REPLs — never learned.
- **Structured output**: any example carrying `--json`, `--jq`, `-o yaml`,
  `--porcelain`, `--format`, … is skipped — truncating machine-consumed
  output breaks the consumer.
- **No shadowing**: bases covered by a built-in rule, a Rust module, a
  user/builtin TOML filter, or a previous evolve run are skipped.
- **Reversible**: `rtk evolve --list`, `rtk evolve --forget <name>`;
  `hooks.exclude_commands` still wins over any learned filter.
- **Off switch**: `[evolve] enabled = false`, or `RTK_EVOLVE_DISABLED=1`.

## Config (`~/.config/rtk/config.toml`)

```toml
[evolve]
enabled = true        # interval trigger (manual `rtk evolve` always works)
interval_hours = 24   # minimum hours between automatic runs
min_count = 3         # sightings required before a command is learned
since_days = 30       # history window analyzed
head_lines = 50       # learned-filter output shape
tail_lines = 20
max_lines = 100
revoke_error_rate = 0.5    # revoke when post-learning errors reach this rate…
revoke_min_errors = 3      # …with at least this many erroring sightings…
revoke_error_margin = 0.2  # …and at least this far above the pre-learning rate
```

## CLI

- `rtk evolve` — run a cycle now
- `rtk evolve --dry-run` — show candidates, write nothing
- `rtk evolve --list` — show learned filters
- `rtk evolve --forget <name|base>` — remove one and never re-learn it
- `rtk evolve --relearn <name|base>` — clear a tombstone
- `rtk evolve --tombstones` — list forgotten / error-revoked commands
- `rtk evolve --quiet` — trigger mode (no output)

## Relationship to `rtk learn`

`learn` teaches the *agent* (writes `.claude/rules/cli-corrections.md` from
fail→correct patterns). `evolve` teaches *rtk itself* (writes filters from
frequency data). They share the history scan but not the output.

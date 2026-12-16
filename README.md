# rtk-rsi

Self-evolving fork of [rtk-ai/rtk](https://github.com/rtk-ai/rtk): the CLI proxy that cuts LLM token consumption by 60-90%, plus an **auto-evolution** loop that learns your own command mix.

Base: upstream `v1.3.0` (Apache-2.0 + BUSL-1.1, licenses unchanged). This repo evolves independently and syncs upstream releases periodically.

## What it adds

`rtk evolve` — every 24h (configurable), a background pass scans your agent session history and learns conservative output filters for the commands you actually run that no built-in rule covers. It also audits its own work: filters whose commands start erroring *after* learning are first relaxed (wider windows), and only revoked if they keep regressing.

```
$ rtk evolve
rtk evolve: learned 1 filter (scanned 35 commands):
  jj status                       5x   e.g. jj status --no-pager

$ rtk gain
...
Evolved filters:   1 commands → 537 saved (30d)
                   evolved-jj-status 1x → 537
```

## Install

Download a prebuilt binary from the [latest workflow run](../../actions/workflows/build-rtk-rsi.yml) artifacts (`rtk-rsi-<target>`), or build from source:

```bash
cargo install --path .
```

Then `rtk init -g` to install the agent hook, as with upstream rtk.

## Usage

1. `rtk evolve` — run an evolution cycle now (`--dry-run` to preview)
2. `rtk evolve --list` / `--forget <name>` / `--relearn <name>` / `--tombstones` — manage the learned set
3. `rtk evolve --repair <name>` — print a repair brief so the agent (Claude Code, Codex, …) can write a semantic replacement filter
4. `rtk gain` — savings, including the evolved-filter attribution line

Config (`~/.config/rtk/config.toml`):

```toml
[evolve]
enabled = true          # interval trigger; `rtk evolve` always works by hand
interval_hours = 24
min_count = 3           # sightings before a command is learned
since_days = 30
revoke_error_rate = 0.5 # error-driven self-repair thresholds
revoke_min_errors = 3
revoke_error_margin = 0.2
```

## How it works

```mermaid
flowchart LR
    A[any rtk command] -->|stale > 24h| B[rtk evolve, detached]
    B --> C[scan session history]
    C --> D{unhandled + frequent?}
    D -->|yes| E[learn truncation filter<br/>~/.config/rtk/evolved-filters.toml]
    E --> F[hook rewrites to rtk cmd]
    F -->|error regression| G[relax: wider window]
    G -->|still regressing| H[revoke + cooldown 3d-30d]
    G -->|quiet| F
    H -->|cooldown expired| D
```

Learned filters live in `~/.config/rtk/evolved-filters.toml` (rtk-owned, trust-gated); your hand-written `filters.toml` is never touched. Full module doc: [`src/evolve/README.md`](src/evolve/README.md).

## Maintenance

Sync upstream releases into this repo:

```bash
git fetch upstream --tags
git merge vX.Y.Z            # latest stable tag
# resolve, then: cargo test --all-features --no-fail-fast
git push origin main
```

## License & attribution

Fork of [rtk](https://github.com/rtk-ai/rtk) © rtk-ai. License terms unchanged: Apache-2.0 (+ BUSL-1.1 where upstream applies it); see `LICENSE`. The `rtk` name and upstream documentation belong to their respective owners.

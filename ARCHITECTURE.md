# Phosphor Shield: Architecture

Rust. GTK 4 and libadwaita for the window only.

| Part | What it does |
|---|---|
| `crates/shield-checks` | The checks (`checks/`), the watchlist's engine (`watchlist.rs`), what needs an administrator (`deep.rs`), and every fix as a named job (`jobs.rs`). Only reads the PC through the `Host` trait, so tests use a made-up PC |
| `crates/phosphor-shield` | The terminal program `phosphor-shield` (no GTK) and the window `/usr/libexec/phosphor-shield-window` |
| `crates/phosphor-shield-helper` | `/usr/libexec/phosphor-shield-helper`, the only part that runs as root, started by polkit for one job |
| `data/watchlist.json` | Known holes, built into the programs. See [docs/WEEKLY.md](docs/WEEKLY.md) |

## From scan to fix

1. All checks run side by side. Each returns findings, or why it couldn't look.
2. A finding has fixes (jobs Shield can do) and steps by hand, each marked safe, careful or extreme.
3. A fix shows its commands. After a yes, the helper checks that the job is called for, notes how things were, runs it and writes the journal.
4. Shield looks again and says whether it helped.

## Files

| What | Where |
|---|---|
| Settings | `~/.config/phosphor-shield/` |
| History, the last scan, changes made as you | `~/.local/share/phosphor-shield/` |
| Changes made as administrator | `/var/lib/phosphor-shield/journal.jsonl` |
| Phosphor Link socket (off at first) | `$XDG_RUNTIME_DIR/phosphor-shield.sock`, mode 0600 |
| polkit actions, one for each job | `/usr/share/polkit-1/actions/io.github.the_cate_tech.PhosphorShield.policy` |
| For Phosphor Local AI | `/usr/share/phosphor/tools/phosphor-shield.json`. See [docs/CONNECTOR.md](docs/CONNECTOR.md) |

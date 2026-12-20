# Phosphor Shield: Architecture

Planned design. Nothing here is built yet; update this file as code lands.

## Stack

Rust + GTK4/libadwaita, plus a polkit helper.

## Parts

- **Window** (`phosphor-shield`): GTK4/libadwaita in the Phosphor Modern look.
- **CLI** (`phosphor-shield <command>`): plain text on the same engine. `--selftest`, `--tool-schema`, `--version` always exist.
- **Engine**: the deterministic core. Everything the app knows comes from here, never from a model.
- **Helper** (`phosphor-shield-helper`): the only part that runs as root, started by polkit for one narrow job at a time. Each job is journaled.
- **Bus** (off by default): JSON lines over `$XDG_RUNTIME_DIR/phosphor-shield.sock`. `phosphor-shield --tool-schema` prints OpenAI-style function definitions so Phosphor or any local model runner can find the tools.

## Where things will live

| What | Where |
|---|---|
| Settings | `~/.config/phosphor-shield/` |
| App data and the change journal | `~/.local/share/phosphor-shield/journal.jsonl` |
| Cache (safe to delete) | `~/.cache/phosphor-shield/` |
| Phosphor bus socket (off by default) | `$XDG_RUNTIME_DIR/phosphor-shield.sock` (mode 0600) |
| polkit actions | `io.github.the_cate_tech.PhosphorShield.<job>`, one per job, in `/usr/share/polkit-1/actions/io.github.the_cate_tech.PhosphorShield.policy` |
| Connection history (later) | `~/.local/share/phosphor-shield/connections.sqlite` |
| Panic zone | a firewalld zone named `phosphor-panic` |

## Phosphor and local models

- The model explains an item or a connection ("this IP belongs to a CDN that Firefox uses"). Reverse lookups only run if the user allows network lookups, with notice first.
- Bus tools: `checklist`, `listening`, `connections`, `propose_fix`, `panic`.
- Fence: Phosphor may read everything, but never disable a protection. Turning a protection off is a human-only button with a clear warning.

Planned bus tools: `checklist`, `listening`, `connections`, `propose_fix`, `panic`.

**Fence:** Phosphor may read everything, but never disable a protection. Turning a protection off is a human-only button with a clear warning.

The model transport is a loopback llama-server or a running Phosphor, both off by default. Models are user-loaded GGUFs and never bundled.

## Suite connections

- Phosphor (network-activity view, model phone-home tests)
- Phosphor Network (shared connection monitor)
- Doctor (SELinux denials)
- petra-setup (newcomer profile)

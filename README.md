# Phosphor Shield

An honest security and privacy checklist, plus a "who phoned home" timeline. It has no fake score and no fear marketing.

> **Status: planning.** No code yet. This repo holds the goals, decisions and plans so the idea is fully written down before development starts. Part of the [Phosphor suite](https://github.com/The-Cate-Tech/phosphor-suite) by Cate-Tech.

## End goal

Anyone can see, in plain language, how protected their PC is and which programs talk to the internet, and fix what matters, without fear marketing or a fake score.

## What it will do

- Who phoned home: a timeline of which programs opened outbound connections, to where, and when. Share this code with Phosphor's planned network-activity view (and Phosphor Network's monitor), so Phosphor's model test (do Qwen models phone home?) and Shield use one engine.
- Checklist, not a score. Each item says what it is, why it matters, your current state and the fix. Items:
  - firewall zone and its open services
  - SELinux enforcing
  - Secure Boot
  - disk encryption (LUKS)
  - pending security updates
  - SSH settings (if sshd is on)
  - listening ports, and which program owns each
  - automatic updates
  - screen lock
- Panic switch: one click moves the firewall to a block-all zone; one click returns it.
- Plain language for each listening port: "port 8096 is Jellyfin, reachable from your LAN".

## First release (v0.1)

- The checklist (all read through D-Bus or system tools), with fixes through polkit, journaled.
- Listening ports with owners (ss plus /proc).
- The panic switch.

See [ROADMAP.md](ROADMAP.md) for what comes after.

## How it fits the suite

Group: **Newcomer rescue**.

- Phosphor (network-activity view, model phone-home tests)
- Phosphor Network (shared connection monitor)
- Doctor (SELinux denials)
- petra-setup (newcomer profile)

Every Phosphor app follows the same rules: zero telemetry, works fully without AI, a local model may only propose and a person approves, GPL-3.0-or-later, RHEL/Rocky 10+ first.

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

## Identity

- Command: `phosphor-shield`
- App ID: `io.github.the_cate_tech.PhosphorShield`
- Repo: `The-Cate-Tech/phosphor-shield`

## Docs

| File | What's in it |
|---|---|
| [ROADMAP.md](ROADMAP.md) | v0.1 scope, what comes later, milestones |
| [DECISIONS.md](DECISIONS.md) | Every decision so far, numbered, with the reason |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Stack, parts, paths, how Phosphor connects |
| [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md) | What must be decided before code |
| [LICENSING.md](LICENSING.md) | Licence, every dependency and how it's used |
| [PRIVACY.md](PRIVACY.md) | Exactly what touches the network, and what never does |
| [TESTING.md](TESTING.md) | The manual and CI test plan |
| [docs/HANDOFF.md](docs/HANDOFF.md) | The original planning brief, kept as written |
| [docs/ICON.md](docs/ICON.md) | Icon spec |
| [CHANGELOG.md](CHANGELOG.md), [TRADEMARKS.md](TRADEMARKS.md) | History, name and icon rules |

## Licence

GPL-3.0-or-later. Copyright (C) 2026 Dennis Walter Godowsky. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md).

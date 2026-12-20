# Phosphor Shield: Roadmap

## End goal

Anyone can see, in plain language, how protected their PC is and which programs talk to the internet, and fix what matters, without fear marketing or a fake score.

## Milestones

| Version | Meaning |
|---|---|
| 0.0 (now) | Planning repo. Docs only. Open questions answered here first. |
| 0.1 | First usable release: the scope below, all packages, tested on Rocky 10 first. |
| 0.2+ | The "Later" list, one item at a time, each with its own decision entry. |
| 1.0 | Feature-complete for the end goal, tested on Petra and clean installs, docs current. |

## v0.1 scope

- The checklist (all read through D-Bus or system tools), with fixes through polkit, journaled.
- Listening ports with owners (ss plus /proc).
- The panic switch.

## Later

- Who phoned home. Sampling with ss/conntrack misses short connections; eBPF is accurate but needs privileges. Decide which and record the trade-off.
- Tailscale awareness: which services are exposed on the tailnet.
- A weekly summary notification.

## Before code starts

1. Answer [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md) and move each answer into [DECISIONS.md](DECISIONS.md).
2. Verify and record every licence listed in [LICENSING.md](LICENSING.md).
3. Make the icon with `tools/make-icon.py` per [docs/ICON.md](docs/ICON.md).
4. Copy the design tokens from Phosphor Mic.

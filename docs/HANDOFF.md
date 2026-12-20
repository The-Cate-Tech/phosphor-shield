> Kept as written when the repo was created. Later changes go in DECISIONS.md, not here.

# Phosphor Shield — Handoff

An honest security and privacy checklist, plus a "who phoned home" timeline. It has no fake score and no fear marketing.

- Repo The-Cate-Tech/phosphor-shield. App ID io.github.the_cate_tech.PhosphorShield. Command `phosphor-shield`.
- Icon: a black shield with a white rim and a centre line, "Shield" in green.
- Stack: Rust + GTK4/libadwaita, plus a polkit helper.

## What sets it apart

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

## v0.1 scope

- The checklist (all read through D-Bus or system tools), with fixes through polkit, journaled.
- Listening ports with owners (ss plus /proc).
- The panic switch.

## Later

- Who phoned home. Sampling with ss/conntrack misses short connections; eBPF is accurate but needs privileges. Decide which and record the trade-off.
- Tailscale awareness: which services are exposed on the tailnet.
- A weekly summary notification.

## Phosphor and local models

- The model explains an item or a connection ("this IP belongs to a CDN that Firefox uses"). Reverse lookups only run if the user allows network lookups, with notice first.
- Bus tools: `checklist`, `listening`, `connections`, `propose_fix`, `panic`.
- Fence: Phosphor may read everything, but never disable a protection. Turning a protection off is a human-only button with a clear warning.

## Licensing notes

- firewalld over D-Bus (no linking). Any eBPF programs, if used, need a GPL-compatible licence; record it.
- No bundled IP reputation or blocklist databases unless their licence is clear and recorded.

## Open questions for Dennis

1. For who phoned home: sampling (simple) or eBPF (accurate, privileged)?
2. Should the panic switch also drop Tailscale, or keep it as a lifeline?
3. Does who-phoned-home live in Shield, Phosphor Network, or a shared crate both use?

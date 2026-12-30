# Phosphor Shield: Licensing

## This project

GPL-3.0-or-later. Copyright (C) 2026 Dennis Walter Godowsky. The names "Phosphor" and "Phosphor Shield" and the icon are trademarks; see [TRADEMARKS.md](TRADEMARKS.md).

## Rules every Phosphor app follows

- Third-party tools are called as separate programs where possible, never linked unless their licence is compatible and recorded here.
- GPL-2.0-only tools are only ever called as separate programs.
- Nothing proprietary is bundled or redistributed. Where a proprietary component is needed, the app points to the vendor or distro source and shows its licence before install.
- Model weights are never bundled; users load their own.

## What it uses

| Part | Licence | How |
|---|---|---|
| GTK 4, libadwaita | LGPL-2.1-or-later | from the system, linked dynamically, window only |
| gtk4-rs, libadwaita-rs | MIT | compiled into the window |
| serde, serde_json, regex, libc | MIT OR Apache-2.0 | compiled in |
| Inter | OFL-1.1 | outlines of six letters in the icon |
| systemd, dnf, rpm, firewalld, OpenSSH, iproute, SELinux tools, crypto-policies, fwupd, mokutil and others | their own | called as separate programs, never linked or carried |

Every crate with its version and licence: [THIRD-PARTY.md](THIRD-PARTY.md), made and checked by `build-aux/gen-third-party.sh`. Checked 2026-12-30: all can be combined with GPL-3.0-or-later.

The explanations, fixes and the watchlist's words are original writing, GPL-3.0-or-later. Nothing was copied from Rocky, Fedora or Red Hat documentation.

The watchlist uses facts (CVE numbers, versions, advisory numbers) from Rocky's advisories, Red Hat's CVE pages and CISA's public catalog, in its own words. No database is carried.

Parts of the code started as Phosphor Doctor 0.2.0, by the same author under the same licence.

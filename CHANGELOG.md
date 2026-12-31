# Changelog

## Unreleased

- **Check for updates gives a real answer.** It asked `dnf`, which silently skips the signed Phosphor repository when an ordinary account runs it, and then said "the newest". It now asks the system's package service (PackageKit, the one behind GNOME Software and KDE Discover) first and dnf only where that isn't running, and it never calls a skipped repository "the newest". With an update waiting it opens Discover on KDE and GNOME Software elsewhere.

## 0.1.0 — 2026-12-30

First release.

- 22 checks: security updates, known holes, firewall, reachable programs, services, SSH, SELinux, Secure Boot, processor, firmware, kernel, encryption, screen lock, accounts, software sources, keys, startup, tampering and more.
- 11 kinds of fixes. The exact command is shown first and checked afterwards, and most can be taken back.
- Steps that can do real damage come with a large warning, the way back and pages to read first. Shield never runs them.
- A list of known holes that's looked over every week. The first one covers holes in glibc, rsyslog, SSSD and the kernel.
- Look deeper, "that's fine", history, a report without your names in it, a terminal mode, and a connector for Phosphor Local AI.

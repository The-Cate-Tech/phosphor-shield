# Changelog

## 0.2.0 — 2027-01-01

- **New: apps nobody updates.** AppImages, programs in `/opt`, `/usr/local` and your home folder, and packages that none of your software sources has. Updates never reach these, so a hole in one stays open until you remember it.
- **New: hidden parts in apps.** Shield looks for known parts that an app brought along without telling people. The first one is Umber Finch, the device check in Claude Desktop (December 2026). It keeps three things apart: the part is in the app now, there are traces that it was at work, and nothing was found. Nothing found isn't proof that it didn't run, and Shield says so.
- **KDE Plasma:** Shield sees whether the screen locks by itself and can fix that, with undo. It notices when SDDM or the Plasma Login Manager logs someone in without a password. Only the login screen that's in use counts, also on GNOME.
- **A guide** for people and for Phosphor Local AI, installed in `/usr/share/phosphor/guides/`.
- The list of known holes was looked over: nothing new for it, and Rocky still has no fix for rsyslog's CVE-2026-151656 (RootRelic).
- **Check for updates gives a real answer.** It asked `dnf`, which silently skips the signed Phosphor repository when an ordinary account runs it, and then said "the newest". It now asks the system's package service (PackageKit, the one behind GNOME Software and KDE Discover) first and dnf only where that isn't running, and it never calls a skipped repository "the newest". With an update waiting it opens Discover on KDE and GNOME Software elsewhere.

## 0.1.0 — 2026-12-30

First release.

- 22 checks: security updates, known holes, firewall, reachable programs, services, SSH, SELinux, Secure Boot, processor, firmware, kernel, encryption, screen lock, accounts, software sources, keys, startup, tampering and more.
- 11 kinds of fixes. The exact command is shown first and checked afterwards, and most can be taken back.
- Steps that can do real damage come with a large warning, the way back and pages to read first. Shield never runs them.
- A list of known holes that's looked over every week. The first one covers holes in glibc, rsyslog, SSSD and the kernel.
- Look deeper, "that's fine", history, a report without your names in it, a terminal mode, and a connector for Phosphor Local AI.

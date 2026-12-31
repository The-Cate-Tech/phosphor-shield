# Phosphor Shield: Decisions

Numbered, never renumbered. A changed decision gets a new entry that says which one it replaces and why. D1–D9 are suite-wide and identical in every Phosphor repo.

### D1. Licence: GPL-3.0-or-later

Copyright held by Dennis Walter Godowsky personally, not the LLC. Names and icons are trademarks (see TRADEMARKS.md); forks rename. Matches every Phosphor app.

### D2. Docs before code

This repo starts as plans only, so the goals, paths and decisions are written down before development and don't get lost.

### D3. Zero telemetry, offline by default

No crash reporters, no analytics, no network code unless a feature needs it. Network features are off by default and announced first. CI proves it with `--selftest` under `unshare -rn`.

### D4. Main target: RHEL/Rocky 10+

It must work first and best there. Fedora, Debian and Arch are tested too.

### D5. Packages

AppImage, RPM (el10, `rpmbuild -ta` on clean Rocky, the reference build), .deb (Debian stable), Arch PKGBUILD, Flatpak (Flathub-shaped, not submitted yet), source tarball with vendored deps, SHA256SUMS.

### D6. Propose, preview, apply, journal, undo

Phosphor and local models only ever propose. A person approves every change in a preview. Applied changes are journaled and undoable where the job allows. There is no auto-apply switch.

### D7. Facts from code, words from the model

A deterministic engine computes, reads and checks. A model only explains, names, summarises and drafts, and its output is always labelled as AI. The app works fully with no model loaded.

### D8. Never run the GUI as root

Privileged steps go through a small helper with narrow polkit actions, one action per job.

### D9. Phosphor Modern look

Dark theme, thin white structure lines, phosphor green for meaning. Tokens copied from Phosphor Mic. Word icon per the suite design guide (https://github.com/The-Cate-Tech/phosphor-suite/blob/main/DESIGN-GUIDE.md).

### D10. Stack

Rust + GTK4/libadwaita, plus a polkit helper.

### D11. A command-line front end

`phosphor-shield` has a plain-text CLI on the same engine as the window, for scripting, SSH and headless use.

### D12. What you read is what runs (2026-12-30)

A fix is a named job. Its commands are built in one place (`jobs.rs`) and used by the window, the terminal and the root helper alike. The helper takes a name and plain values, never a command, checks their shape, and checks that the job is called for. Some jobs have two commands (now, and from the next restart on); each is shown. After D8 there's one polkit action for each job.

### D13. Rocky and RHEL 10, RPM first (2026-12-30)

Changes D4 and D5 for now. Fixed versions, file places and tools are Rocky's; on another system Shield would guess, and a security tool mustn't. Other packages come once the suite's RPMs are tested (Dennis, 2026-12-30).

### D14. Three kinds of steps, and Shield never runs an extreme one (2026-12-30)

Dennis asked for safe, easy solutions where possible, and huge warnings on commands that should be double-checked online first.

- **Safe** steps have a button, or are harmless to paste.
- **Careful** steps say how to take them back.
- **Extreme** steps can lock someone out, stop the PC from starting or lose data. They show what can go wrong, the way back and the makers' pages. The command appears after two ticks in the window, or with `--risky` in the terminal. There's no button that runs one.

A list of words (`looks_extreme`) holds every step by hand in the tests against its label, so a dangerous command can't slip in as an ordinary one. A local AI gets the warning, not the command.

### D15. Known holes are data, and arrive only as a signed update (2026-12-30)

`data/watchlist.json` is looked over every week ([docs/WEEKLY.md](docs/WEEKLY.md)). It's built into the program. Shield doesn't download it: a list fetched on the side would need its own signatures and a network connection, and dnf already does both well. Rules can only look and explain. What Shield may do stays in code. After 45 days without a new list, Shield says it's old.

A package without a fix has `bad_up_to`. Newer versions aren't accused, because Shield can't know; the weekly look settles it.

### D16. "That's fine" is an answer (2026-12-30)

Someone who uses printing shouldn't be asked about it at every scan. Such findings can be set aside and brought back in Settings. Serious ones can't.

### D17. An ordinary scan never asks for a password (2026-12-30)

firewalld asks for one before it tells its rules, found while testing. So those, SSH's settings, sudo, empty passwords and altered programs are read only with "Look deeper", in one go through the helper. Without it, Shield says what it couldn't see. The helper gives out names of accounts without a password, never password hashes.

### D18. Phosphor Local AI (2026-12-30)

The same connector as Doctor ([docs/CONNECTOR.md](docs/CONNECTOR.md)). Off at first. A fix waits for a click in Shield's window.

### D19. The terminal program links no GTK (2026-12-30)

It has to work on a server and over SSH. The window is a second program, and its libraries are only recommended.

### D20. Built from Doctor's code (2026-12-30)

History, undo, the redacted report, the helper's frame and the window started as copies of Phosphor Doctor 0.2.0, same author and licence. A shared crate is better in the long run; it waits until both have settled.

### D21. Shield never changes anything by itself (2026-12-30)

It asks each time, for each command. There's no "fix everything" button and no `--yes`. It also refuses to close SSH while someone is connected over SSH.

### D22. Left out of 0.1 (2026-12-30)

- **Panic switch:** firewalld's own cuts Tailscale and SSH too, and can lock someone out of a PC they can't walk to. It needs Dennis's answer first ([OPEN-QUESTIONS.md](OPEN-QUESTIONS.md)).
- **Who phoned home:** a feature of its own, and sampling would miss most of it.

### D23. No score, no alarm for ordinary things (2026-12-30)

"Serious" is kept for what lets someone take over the PC. A choice, such as printing being on, is only good to know.

### D24. Installing Shield switches nothing on (2026-12-30)

firewalld and fwupd are only suggested by the RPM. As recommended packages they'd be installed and start by themselves: a second firewall could shut a server's programs off, and fwupd fetches from the internet on a timer. Shield says when they're missing, and the person decides.

### D25. Check for updates asks PackageKit first (2026-12-30)

The suite's rule since 2026-12-30; the evidence and the options that were turned down are in SOFTWARE-MANAGERS.md in The-Cate-Tech/phosphor-packages. Found with Phosphor Mic on Rocky 10.3: `dnf check-update` run by an ordinary account skips a signed repository (the key isn't in that account's dnf cache and `--assumeno` declines it) and still exits with 0, so the button said "the newest" with an update waiting. PackageKit, the service behind GNOME Software and KDE Discover, holds the key and answers correctly for any account, whichever repository the package came from. So: `pkcon -p get-updates` first; dnf only where that can't be asked, and a repository dnf skipped is reported as "couldn't check". Never `-y`, never a key accepted, nothing installed, no forced refresh (it can ask for a password). The answer is as fresh as PackageKit's cache. To install, the button opens Discover on KDE and GNOME Software elsewhere. Known gap: Fedora Workstation 44 and later, where GNOME Software no longer uses PackageKit; nothing was tested on Fedora.

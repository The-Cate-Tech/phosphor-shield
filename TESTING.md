# Phosphor Shield: Testing

## 0.2.0, tested on 2027-01-01 by Claude

In Rocky 10.3 containers, without systemd running. Dennis hasn't tried this version yet.

| What | How it went |
|---|---|
| Unit tests (81), clippy, `--selftest` also without a network | pass |
| A planted `app.asar` of 99 MB with the text in it, a trace file and a log line | each found and kept apart; the whole scan takes 2.4 seconds |
| The same app without the text | "None of the known ones. That's no proof that one never ran" |
| A pipe in place of the file | says that it can't look inside, and doesn't hang |
| An AppImage, a folder in `/opt`, a script in `/usr/local/bin`, a package from a file | all four listed |
| The Phosphor repository's own setup package, installed from a file | not listed, which is right |
| A source whose list dnf can't read | "couldn't check". The first version of the check accused that setup package here; fixed before release (D27) |
| KDE Plasma 6.7's lock, with its compositor (KWin) running without a screen | switched off: found. Fixed, checked again, taken back: the settings file is as before |
| Network connections during a scan (strace) | none |
| The window, with a made-up PC and with a real scan, under GNOME's compositor | opens, scans, shows the new findings |
| The window under KDE's compositor | starts, draws and stays open; the protocol was read, no picture was taken and nothing was clicked |
| RPM built offline from the vendored tarball | the store audit passes |
| Installed on a bare Rocky 10.3 with only its own sources and no desktop | works |
| GNOME Software 47 and KDE Discover 6.7, from a test copy of the repository with a throwaway key | found, with icon, pictures and version. GNOME Software offers 0.1.0 → 0.2.0, and PackageKit installs it |
| The weekly look: Rocky's advisories since 2026-12-30 and CISA's list of 2026-12-31 | nothing for the list. Rocky's newest rsyslog is still 8.2604.0-5.el10_3.4, without the fix |

### Not tested in 0.2.0

- **A real Claude Desktop.** The file and the traces were made up from what outsiders published. Nobody has shown the trace files from a real Linux PC.
- Any real PC, and a real GNOME or KDE desktop with a person clicking. That includes the fix for KDE's lock pressed in the window, and waiting five minutes to see it lock.
- Automatic login with SDDM or the Plasma Login Manager running: only unit tests, against the files KDE's settings write.
- SELinux on.
- The Check for Updates button clicked in the window.
- RHEL, AlmaLinux and Fedora.

The store pictures are still those of 0.1.0, so they say "22 parts checked". Nothing else on them has changed.

### On a real PC, by a person

1. Scan. Is everything under "no software source updates" really something you have to update yourself? Is something missing?
2. If Claude Desktop is installed: does Shield find it, or does "What was checked" say that it isn't on this PC? Then it's in a place Shield doesn't look.
3. On KDE: switch the automatic lock off in KDE's settings, scan, fix it in the window, wait five minutes, take it back.

## 0.1.0, tested on 2026-12-30 by Claude

In a Rocky 10.3 container with systemd, firewalld, polkit and sshd running, as an ordinary user over SSH with real password prompts:

| What | How it went |
|---|---|
| Unit tests, clippy, `--selftest` (also without a network) | pass |
| A stock Rocky 10.3 | finds the glibc and rsyslog holes, 14 waiting fixes; no false alarm about tampering |
| Fixes made for real, then checked | printing off, a firewall opening closed, firewall on, kernel switch on, encryption rules, a source off, a key made private, security updates installed |
| Each of those taken back (not the updates) | everything exactly as before |
| Closing SSH while connected over SSH | refused |
| Planted: second root account, account without a password, sudo without one, altered system program, hidden set-uid shell, open system files, root login over SSH, `alias sudo`, odd autostart, unsigned source | all found |
| The rsyslog workaround and its way back | works, and the finding goes away |
| Network connections during a scan (strace) | none |
| The window with a made-up PC, wide and narrow | looked at; the extreme step stays hidden until both boxes are ticked |

## Not tested

- **Any real hardware.** Firmware updates (fwupd), Secure Boot, drive encryption on real drives, NVIDIA.
- SELinux on: the test container has none, so `setenforce` was never run for real.
- The window on a real GNOME desktop: the password window, the screen lock fix, opening links, "Open in a terminal".
- Docker, Bluetooth, Samba, NFS and the other service switches than printing. They use the same code.
- Known-hole rules for the kernel and SSSD, except in unit tests.
- RHEL and AlmaLinux. They're expected to work the same.

## On a real PC, by a person

1. `phosphor-shield --selftest`, then a scan and a look deeper in the window. Is anything wrong or missing?
2. Is there no password question during an ordinary scan?
3. Switch printing off and take it back in History.
4. "The screen doesn't lock by itself", if it shows up: fix it, and undo it.
5. Open an extreme step (Secure Boot, if it's off). Do the links open? Don't run it.
6. "That's fine" on something, then bring it back in Settings.

## The update check after the change of 2026-12-30 (released with 0.2.0)

By Claude, in a cloud container. Dennis has not tested it.

- Tested: its unit tests for reading PackageKit's and dnf's answers pass.
- Tested with Phosphor Mic, not with Phosphor Shield: the two commands themselves, on Rocky 10.3 as an ordinary account with a signed test repository offering a newer version. `pkcon -p get-updates` reported it; `dnf -q --assumeno check-update` exited with 0 and reported nothing.
- Not tested: the button clicked in Phosphor Shield's window; opening Discover on KDE; Fedora. No RPM was built from this change.

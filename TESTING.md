# Phosphor Shield: Testing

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

## The update check after the change of 2026-12-30 (not released)

By Claude, in a cloud container. Dennis has not tested it.

- Tested: its unit tests for reading PackageKit's and dnf's answers pass.
- Tested with Phosphor Mic, not with Phosphor Shield: the two commands themselves, on Rocky 10.3 as an ordinary account with a signed test repository offering a newer version. `pkcon -p get-updates` reported it; `dnf -q --assumeno check-update` exited with 0 and reported nothing.
- Not tested: the button clicked in Phosphor Shield's window; opening Discover on KDE; Fedora. No RPM was built from this change.

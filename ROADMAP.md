# Phosphor Shield: Roadmap

## End goal

Anyone can see, in plain language, how protected their PC is and which programs talk to the internet, and fix what matters, without fear marketing or a fake score.

## Done: 0.1.0 (2026-12-30)

22 checks, 11 kinds of fixes with undo where that's possible, warnings in front of extreme steps, the watchlist, look deeper, history, a redacted report, a window and a terminal mode, the connector for Phosphor Local AI. RPM for Rocky/RHEL 10.

## Every week

The watchlist ([docs/WEEKLY.md](docs/WEEKLY.md)), as a point release.

## 0.2

- A reminder for a monthly checkup that shows only what changed.
- The panic switch, once its question is answered.
- More checks: Flatpak permissions and updates, AppImages and add-ons that get no updates, unused accounts, USB devices, automatic updates, other people's SSH keys in `authorized_keys`, Podman containers.
- Reading a service's last use, where systemd knows it.
- **What's inside your apps, part 1: known cases.** The watchlist learns a second kind of entry: a component that an app shipped without telling people, found by its file names and by text inside the app's files. Each entry names its source, the maker's own statement and the first clean version. First entry: Umber Finch in Claude Desktop (December 2026). The result keeps three things apart: the code is installed, there are traces that it ran, and nothing was found. "Nothing found" is never shown as proof that it didn't run.
- Apps that dnf and Flatpak don't manage (in `/usr/local`, `/opt` or the home folder), because nobody updates those.

## Later

- Who phoned home. Sampling with ss misses short connections; eBPF is accurate but needs privileges.
- **What's inside your apps, part 2: what changed.** After an update, show what's new in an app: programs, encrypted or unreadable files, things that start by themselves, permissions. These are facts to look at, not accusations: many honest apps ship files like that. Shield can't read encrypted code or say what it does, and it says so. Together with who phoned home, it shows whether an app talks to somewhere new.
- Which services are exposed on the tailnet.
- Other packages (AppImage, .deb, Arch, Flatpak), after the suite's RPMs. Other systems need their own versions in the watchlist.
- One shared crate for Doctor's and Shield's common parts.

## 1.0

An outside security review of the helper, and the checklist in [TESTING.md](TESTING.md) done on real hardware.

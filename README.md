# Phosphor Shield

<img src="data/icons/hicolor/128x128/apps/io.github.the_cate_tech.PhosphorShield.png" align="right" alt="">

**How safe is this PC?** Shield looks for missing updates, open doors, known holes and signs of tampering, and tells you what to do about each in plain English. Safe fixes are one click and a password, and most can be taken back. Anything that could do real damage comes with a large warning instead of a button.

For Rocky and RHEL 10. Part of the [Phosphor suite](https://github.com/The-Cate-Tech/phosphor-suite) by Dennis Godowsky, a.k.a. Cate-Tech.

![A finding, with a fix Shield can make](docs/screenshots/finding.png)

## Install

Add the Phosphor repository once. After that, Shield installs and updates like everything else:

```bash
sudo dnf install https://the-cate-tech.github.io/phosphor-packages/phosphor-repo.rpm
sudo dnf install phosphor-shield
```

On a server without a desktop, leave the window's libraries out:

```bash
sudo dnf install --setopt=install_weak_deps=False phosphor-shield
```

## What it checks

| | Finds, for example |
|---|---|
| Security updates | fixes from Rocky's own advisories that aren't installed, or a PC that hasn't looked for a week |
| Known holes | the ones used in attacks now, and ones that have no update yet, from a [list looked over every week](docs/WEEKLY.md) |
| Waiting for a restart | a fixed kernel that's installed but not running |
| Firewall \* | off, or letting everything in |
| Programs the network can reach \* | which program waits on which port, and whether strangers there are a danger |
| Services you may not need | printing, remote login, file sharing, Bluetooth and others, each with a switch |
| Remote login (SSH) \* | administrator login, passwords, accounts without one |
| SELinux, Secure Boot, kernel protections, encryption rules | switched off or weakened |
| Processor and firmware | weaknesses that aren't covered, firmware updates |
| Drive encryption, screen lock | whether a stolen or unattended PC gives everything away |
| Accounts \* | a second administrator in disguise, no password, sudo without a password, automatic login |
| Software sources and packages | sources and packages nobody signed |
| Keys and passwords in your files | files others can read, SSH keys without a passphrase |
| Docker | open to every account or to the network |
| Apps nobody updates | AppImages, programs in `/opt`, `/usr/local` or your home folder, and packages that none of your software sources has |
| Hidden parts in apps | known parts that an app brought along without telling people, from [the same list](docs/WEEKLY.md#a-hidden-part). It says whether the part is there now and whether there are traces that it ran. Finding nothing is no proof that it didn't |
| What starts by itself | the usual tricks to stay after a break-in |
| Signs of tampering \* | altered system programs, hidden ways to become administrator, programs in temporary folders |

\* Complete only with **Look deeper**, which asks for an administrator's password once. It only reads.

**When Shield can't check something, it says so.** It never calls something fine without looking. There's no score: a number can't tell you what to do.

## Fixes and warnings

- **Safe:** Shield shows the exact command, explains every word, and runs it if you say yes. It checks again afterwards. There are 12 kinds, all but the two update ones with undo.
- **Careful:** something to run yourself, with how to take it back.
- **Extreme:** it could lock you out, stop the PC from starting or lose data. You see what can go wrong, the way back and the makers' own pages first. The command appears only after you've ticked that you read about it and have a copy of your files. Shield never runs these.

![The warning in front of a step that can do real damage](docs/screenshots/warning.png)

Something is fine the way it is? Say so, and Shield stops mentioning it. Serious findings always stay.

## In the terminal

```bash
phosphor-shield scan --deep
phosphor-shield explain 1
phosphor-shield fix 1
```

`phosphor-shield --help` lists the rest: `keep`, `known`, `history`, `undo`, `report`.

## What it isn't

Shield isn't a virus scanner and can't prove that a PC is clean: a good intruder can hide from any program that runs on the same PC. It hasn't had an outside security review. It covers Rocky and RHEL 10, not other systems.

It can find a hidden part that somebody has already exposed. It can't find the next one, read scrambled code or say what it does. It looks for apps in the usual places, and can't look inside an AppImage that isn't running.

## Privacy

No telemetry, no account. A scan makes no network connection at all: it uses the lists dnf already fetched. See [PRIVACY.md](PRIVACY.md).

## AI assistance

Most of the code and documentation here is written by Claude, an AI assistant made by Anthropic, working to Dennis Godowsky's direction. Commits say so. [TESTING.md](TESTING.md) says what was tested and what wasn't.

The first entry under hidden parts is about Anthropic's own app, and Claude wrote it. So it follows the rule for every entry: the maker's statement and outsiders' findings are both linked, and a test checks that they are. Read them and judge for yourself.

The policy for the whole suite: [AI-POLICY.md](AI-POLICY.md).

## Build it yourself

```bash
sudo dnf install rust cargo gcc make gtk4-devel libadwaita-devel
make
sudo make install
```

GPL-3.0-or-later. The name and icon: [TRADEMARKS.md](TRADEMARKS.md).

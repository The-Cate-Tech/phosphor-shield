// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Programs that neither dnf nor Flatpak looks after. Their holes stay open until a person
//! remembers them, so Shield remembers for you.

use super::{Answer, Ctx, Skip};
use crate::jobs::quoted;
use crate::{many, Finding, Host, Level};
use std::collections::HashSet;

const IMAGES: [&str; 8] = ["~", "~/Applications", "~/Apps", "~/bin", "~/.local/bin", "~/Downloads", "/opt", "/usr/local/bin"];
const COMMANDS: [&str; 4] = ["/usr/local/bin", "/usr/local/sbin", "~/.local/bin", "~/bin"];
const SHOWN: usize = 60;

fn image(name: &str) -> bool {
    name.to_lowercase().ends_with(".appimage")
}

/// Which of these paths does no package own? `None`: rpm didn't answer.
fn strays(h: &dyn Host, paths: Vec<String>) -> Option<Vec<String>> {
    let mut out = vec![];
    for some in paths.chunks(200) {
        let mut argv = vec!["rpm", "-qf", "--qf", "owned\n", "--"];
        argv.extend(some.iter().map(String::as_str));
        let o = h.run(&argv).ok()?;
        let t = o.both();
        let free: HashSet<&str> = t.lines().filter_map(|l| l.strip_prefix("file ")?.strip_suffix(" is not owned by any package")).collect();
        if free.is_empty() && !t.contains("owned") {
            return None;
        }
        out.extend(some.iter().filter(|p| free.contains(p.as_str())).cloned());
    }
    Some(out)
}

/// The program a launcher starts, when that's a full path.
fn target(launcher: &str) -> Option<String> {
    let exec = launcher.lines().find_map(|l| l.trim().strip_prefix("Exec="))?.trim();
    // `env A=b /path`, and paths in quotes.
    let exec = exec.strip_prefix("env ").unwrap_or(exec).trim_start();
    let mut rest = exec;
    while let Some((w, r)) = rest.split_once(' ').filter(|(w, _)| w.contains('=') && !w.starts_with(['/', '"'])) {
        let _ = w;
        rest = r.trim_start();
    }
    let p = match rest.strip_prefix('"') {
        Some(r) => r.split('"').next()?,
        None => rest.split_whitespace().next()?,
    };
    p.starts_with('/').then(|| p.to_string())
}

/// `~/Applications/Foo_Bar-1.2.AppImage` as `foo`, to search for.
fn word(path: &str) -> String {
    let n = path.rsplit('/').next().unwrap_or("");
    let w: String = n.chars().take_while(|c| c.is_alphabetic()).collect();
    if w.len() > 2 {
        w.to_lowercase()
    } else {
        n.to_lowercase()
    }
}

pub fn run(c: &Ctx) -> Answer {
    let h = c.h;
    let home = h.var("HOME").filter(|p| h.exists(p)).ok_or(Skip::Unknown("Your home folder can't be read".into()))?;
    let full = |p: &str| p.strip_prefix('~').map_or(p.to_string(), |r| format!("{home}{r}"));
    let short = |p: &str| p.strip_prefix(&home).filter(|r| r.starts_with('/')).map_or(p.to_string(), |r| format!("~{r}"));
    let line = |p: &String| match h.age(p).map(|s| s / 86400) {
        Some(d) if d > 1 => format!("{} (last changed {d} days ago)", short(p)),
        _ => short(p),
    };
    let listed = |f: Finding, all: &[String]| {
        let f = f.saw_all(all.iter().take(SHOWN).map(line));
        if all.len() > SHOWN {
            f.saw(format!("and {} more", all.len() - SHOWN))
        } else {
            f
        }
    };
    let mut found = vec![];

    let mut images: Vec<String> = vec![];
    for d in IMAGES.map(full) {
        images.extend(h.list(&d).unwrap_or_default().into_iter().filter(|n| image(n)).map(|n| format!("{d}/{n}")));
    }

    // Folders in /opt. One that a package made may hold files that no package lists, so ask
    // about what's inside as well.
    let mut big: Vec<String> = vec![];
    let mut asked = true;
    for n in h.list("/opt").unwrap_or_default().into_iter().filter(|n| !image(n)) {
        let p = format!("/opt/{n}");
        let Some(inside) = h.list(&p) else { continue };
        let mut all = vec![p.clone()];
        all.extend(inside.iter().take(40).map(|i| format!("{p}/{i}")));
        let whole = all.len();
        match strays(h, all) {
            Some(s) if s.len() == whole && whole > 1 => big.push(p),
            Some(_) => {}
            None => asked = false,
        }
    }
    // Apps in the home folder that put themselves into the menu.
    let menu = full("~/.local/share/applications");
    for n in h.list(&menu).unwrap_or_default().iter().filter(|n| n.ends_with(".desktop")) {
        let Some(p) = h.read(&format!("{menu}/{n}")).as_deref().and_then(target) else { continue };
        let own = p.starts_with(&format!("{home}/")) && !image(&p) && h.exists(&p);
        // Games from Steam and apps from a browser start through a program that updates them.
        if own && !p.contains("/flatpak/exports/") && !p.contains("/.steam/") && !big.contains(&p) {
            big.push(p);
        }
    }
    let mut small: Vec<String> = vec![];
    for d in COMMANDS.map(full) {
        for n in h.list(&d).unwrap_or_default().into_iter().filter(|n| !image(n)) {
            let p = format!("{d}/{n}");
            // A link to something a package brought is looked after there.
            let real = h.link(&p).unwrap_or_default();
            let runs = !real.is_empty() || h.mode(&p).is_some_and(|m| m & 0o170000 == 0o100000 && m & 0o111 != 0);
            if runs && !real.starts_with("/usr/bin/") && !real.starts_with("/usr/lib") && !big.contains(&p) {
                small.push(p);
            }
        }
    }
    match strays(h, small.clone()) {
        Some(s) => small = s,
        None if !small.is_empty() => asked = false,
        None => {}
    }

    const WHY: &str = "Updates from Rocky and Flathub don't reach them. When a hole is found, they keep it until you get a new version yourself.";
    if let Some(first) = images.first() {
        found.push(
            listed(
                Finding::new(
                    "unmanaged-appimages",
                    Level::Note,
                    format!("{} that no software source updates", many(images.len(), "AppImage")),
                    format!("{WHY} Some AppImages can update themselves: look in their menu or settings."),
                ),
                &images,
            )
            .hand(
                "See whether one of your software sources has the same app. Put its name in place of the last word:",
                format!("dnf search {}", quoted(&[word(first)])),
            ),
        );
    }
    if let Some(first) = big.first() {
        found.push(
            listed(
                Finding::new(
                    "unmanaged-apps",
                    Level::Note,
                    format!("{} that no software source updates", many(big.len(), "app")),
                    format!("{WHY} Some of them, such as browsers and games, can update themselves. For the others, look at their makers' pages now and then."),
                ),
                &big,
            )
            .hand("See whether one of your software sources has the same app. Put its name in place of the last word:", format!("dnf search {}", quoted(&[word(first)]))),
        );
    }
    if let Some(first) = small.first() {
        found.push(
            listed(
                Finding::new(
                    "unmanaged-commands",
                    Level::Note,
                    format!("{} that no software source updates", many(small.len(), "command")),
                    format!("{WHY} Scripts that you wrote yourself are fine here. So are tools that another one looks after, such as pip, cargo or npm, as long as you use it to update them."),
                ),
                &small,
            )
            .hand("Find out what one of them is:", format!("file -L {}", quoted(std::slice::from_ref(first)))),
        );
    }
    match packages(h) {
        Some(p) if !p.is_empty() => found.push(
            Finding::new(
                "unmanaged-packages",
                Level::Note,
                format!("{} that none of your software sources has", many(p.len(), "package")),
                "You installed them from a file, or the source they came from is gone or switched off. They stay as they are, with any hole that's found in them.",
            )
            .saw_all(p.iter().take(SHOWN).cloned())
            .hand("Find out what one of them is and who made it:", format!("rpm -qi {}", quoted(std::slice::from_ref(&p[0])))),
        ),
        Some(_) => {}
        None => asked = false,
    }
    if found.is_empty() && !asked {
        return Err(Skip::Unknown("rpm or dnf couldn't say which programs belong to a software source".into()));
    }
    if !asked {
        found[0].evidence.push("(rpm or dnf couldn't say whether there are more)".into());
    }
    Ok(found)
}

/// Installed packages that no source offers, from the lists dnf already has.
fn packages(h: &dyn Host) -> Option<Vec<String>> {
    let o = h.run(&["dnf", "-C", "repoquery", "--extras", "--qf", "%{name}\t%{from_repo}"]).ok().filter(|o| o.ok())?;
    // dnf leaves out a source whose list it can't read, and then everything from it looks lost.
    // It still ends well, and with -q it wouldn't even say so.
    if ["Ignoring repositories", "no cache for", "GPG"].iter().any(|w| o.both().contains(w)) {
        return None;
    }
    let on: HashSet<String> = super::sources::repos(h).into_iter().filter(|r| r.enabled).map(|r| r.id).collect();
    let mut v: Vec<String> = o
        .out
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(n, from)| !n.is_empty() && *n != "gpg-pubkey" && !on.contains(*from))
        .map(|x| x.0.to_string())
        .collect();
    v.sort();
    v.dedup();
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;

    const DNF: &str = "dnf -C repoquery --extras --qf %{name}\t%{from_repo}";
    fn pc() -> Fake {
        Fake::new().env("HOME", "/home/sam").file("/home/sam/.bashrc", "").file("/etc/yum.repos.d/a.repo", "[baseos]\n[phosphor]\n")
    }
    fn qf(h: Fake, paths: &str, out: &str) -> Fake {
        h.cmd(&format!("rpm -qf --qf owned\n -- {paths}"), 1, out)
    }
    fn free(p: &str) -> String {
        format!("file {p} is not owned by any package\n")
    }

    #[test]
    fn a_tidy_pc() {
        assert!(go(run, &pc().cmd(DNF, 0, "")).is_empty());
        assert!(matches!(skipped(run, &pc()), Skip::Unknown(_)));
    }

    #[test]
    fn what_nobody_updates() {
        let h = pc()
            .cmd(DNF, 0, "lone-app\t@commandline\nshield\tphosphor\ngpg-pubkey\t\nold\tgone-repo\n")
            .file("/home/sam/Applications/Foo-1.2.AppImage", "")
            .aged("/home/sam/Applications/Foo-1.2.AppImage", 400 * 86400)
            .file("/opt/resolve/bin", "")
            .file("/opt/google/chrome", "")
            .file("/home/sam/.local/share/applications/x.desktop", "[Desktop Entry]\nExec=env A=1 \"/home/sam/my apps/x\" %U\n")
            .file("/home/sam/my apps/x", "")
            .file("/home/sam/.local/share/applications/s.desktop", "Exec=steam steam://rungameid/1\n")
            .perm("/usr/local/bin/tool", 0o100755)
            .perm("/usr/local/bin/readme", 0o100644)
            .symlink("/usr/local/bin/vi", "/usr/bin/vim");
        let h = qf(h, "/opt/resolve /opt/resolve/bin", &(free("/opt/resolve") + &free("/opt/resolve/bin")));
        let h = qf(h, "/opt/google /opt/google/chrome", &(free("/opt/google") + "owned\n"));
        let h = qf(h, "/usr/local/bin/tool", &free("/usr/local/bin/tool"));
        let f = go(run, &h);
        let seen = |id: &str| f.iter().find(|f| f.id == id).unwrap().evidence.clone();
        assert_eq!(f.len(), 4);
        assert_eq!(seen("unmanaged-appimages"), ["~/Applications/Foo-1.2.AppImage (last changed 400 days ago)"]);
        assert_eq!(seen("unmanaged-apps"), ["/opt/resolve", "~/my apps/x"]);
        assert_eq!(seen("unmanaged-commands"), ["/usr/local/bin/tool"]);
        assert_eq!(seen("unmanaged-packages"), ["lone-app", "old"]);
        assert_eq!(f[0].by_hand[0].command, "dnf search foo");
    }

    #[test]
    fn a_source_dnf_could_not_read_accuses_nobody() {
        let h = pc().cmd(DNF, 0, "phosphor-repo\t@commandline\n");
        let mut h2 = pc();
        h2.commands.insert(
            DNF.into(),
            Ok(crate::host::Out {
                code: Some(0),
                out: "phosphor-repo\t@commandline\n".into(),
                err: "Error: Cache-only enabled but no cache for 'phosphor'\nIgnoring repositories: phosphor\n".into(),
            }),
        );
        assert_eq!(go(run, &h).len(), 1);
        assert!(matches!(skipped(run, &h2), Skip::Unknown(_)));
    }

    #[test]
    fn launchers() {
        assert_eq!(target("Exec=/a/b %U").as_deref(), Some("/a/b"));
        assert_eq!(target("Exec=env X=\"1\" Y=2 /a/b --z").as_deref(), Some("/a/b"));
        assert_eq!(target("Exec=firefox https://x.example/?a=b"), None);
        assert_eq!(target("Name=x"), None);
    }
}

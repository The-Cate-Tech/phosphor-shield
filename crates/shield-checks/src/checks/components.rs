// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Parts that an app brought along without telling people. The list is data, next to the
//! known holes (data/watchlist.json). Three answers are kept apart: the part is in the app
//! now, there are traces that it was at work, and nothing was found. The last one is never
//! shown as proof that it didn't run (D26).

use super::{Answer, Ctx, Skip};
use crate::watchlist::{list, Component, Trace};
use crate::{Finding, Host, Level};
use regex::Regex;

/// Where programs live, and how deep to look inside one.
const PLACES: [(&str, usize); 14] = [
    ("/usr/lib", 5),
    ("/usr/lib64", 5),
    ("/usr/share", 5),
    ("/opt", 5),
    ("/usr/local", 5),
    ("/usr/local/lib", 5),
    ("/usr/local/share", 5),
    ("/var/lib/flatpak/app", 9),
    ("~/.local/share/flatpak/app", 9),
    ("~/.local/share", 5),
    ("~/.local/lib", 5),
    ("~/.local/opt", 5),
    ("~/Applications", 5),
    ("~", 5),
];
const IMAGES: [&str; 5] = ["~", "~/Applications", "~/Downloads", "~/.local/bin", "/opt"];

fn full(home: &str, p: &str) -> String {
    p.strip_prefix('~').map_or(p.to_string(), |r| format!("{home}{r}"))
}
fn short(home: &str, p: &str) -> String {
    p.strip_prefix(home).filter(|r| r.starts_with('/')).map_or(p.to_string(), |r| format!("~{r}"))
}

/// Every file called `name` in `top`, without an endless search.
fn inside(h: &dyn Host, top: &str, name: &str, deep: usize, found: &mut Vec<String>) {
    let mut todo = vec![(top.to_string(), deep)];
    let mut looked = 0;
    while let Some((dir, left)) = todo.pop() {
        looked += 1;
        if looked > 3000 {
            return;
        }
        for n in h.list(&dir).unwrap_or_default() {
            let p = format!("{dir}/{n}");
            if n == name {
                if !found.contains(&p) {
                    found.push(p);
                }
            } else if left > 1 && n != "node_modules" {
                todo.push((p, left - 1));
            }
        }
    }
}

struct There {
    /// The files to look in.
    files: Vec<String>,
    /// One file with everything packed inside: Shield can't look there unless it's running.
    images: Vec<String>,
}

fn find(h: &dyn Host, home: &str, c: &Component) -> There {
    let named = |n: &str| c.names.iter().any(|x| n.to_lowercase().contains(x.as_str()));
    let mut t = There { files: vec![], images: vec![] };
    for (place, deep) in PLACES {
        let dir = full(home, place);
        // ~/.claude and the like hold settings and would take long.
        for n in h.list(&dir).unwrap_or_default().iter().filter(|n| named(n) && !n.starts_with('.')) {
            inside(h, &format!("{dir}/{n}"), &c.file, deep, &mut t.files);
        }
    }
    // Wherever it was unpacked, a running copy gives its place away. So does a running AppImage.
    for pid in h.list("/proc").unwrap_or_default().iter().filter(|n| n.bytes().all(|b| b.is_ascii_digit())) {
        let Some(exe) = h.link(&format!("/proc/{pid}/exe")) else { continue };
        if let Some((dir, _)) = exe.rsplit_once('/').filter(|x| named(x.1) && !x.0.ends_with("/bin")) {
            inside(h, dir, &c.file, 3, &mut t.files);
        }
    }
    for dir in IMAGES.map(|p| full(home, p)) {
        let names = h.list(&dir).unwrap_or_default();
        t.images.extend(names.into_iter().filter(|n| named(n) && n.to_lowercase().ends_with(".appimage")).map(|n| format!("{dir}/{n}")));
    }
    t
}

fn traces(h: &dyn Host, home: &str, all: &[Trace]) -> Vec<String> {
    let mut v = vec![];
    for t in all {
        match t {
            Trace::File { path, means } => {
                if h.exists(&full(home, path)) {
                    v.push(format!("{path}: {means}"));
                }
            }
            Trace::Line { folder, ending, pattern, means } => {
                let Ok(re) = Regex::new(pattern) else { continue };
                let dir = full(home, folder);
                for n in h.list(&dir).unwrap_or_default().iter().filter(|n| n.ends_with(ending.as_str())) {
                    let text = h.read(&format!("{dir}/{n}")).unwrap_or_default();
                    if let Some(l) = text.lines().find(|l| re.is_match(l)) {
                        v.push(format!("{folder}/{n}: {}", l.trim()));
                        v.push(format!("    which means: {means}"));
                    }
                }
            }
        }
    }
    v
}

pub fn run(c: &Ctx) -> Answer {
    look(c.h, &list().components)
}

fn look(h: &dyn Host, all: &[Component]) -> Answer {
    let home = h.var("HOME").filter(|p| h.exists(p)).ok_or(Skip::Unknown("Your home folder can't be read".into()))?;
    let (mut found, mut blind, mut any) = (vec![], vec![], false);
    for c in all {
        let t = find(h, &home, c);
        let seen = traces(h, &home, &c.traces);
        any |= !t.files.is_empty() || !t.images.is_empty() || !seen.is_empty() || h.exists(&full(&home, &c.settings));
        let (mut has, mut closed): (Vec<String>, Vec<String>) = (vec![], t.images.clone());
        for f in &t.files {
            match h.holds(f, &c.text) {
                Some(true) => has.push(f.clone()),
                Some(false) => {}
                None => closed.push(f.clone()),
            }
        }
        let read = |f: Finding| {
            let f = f.saw(format!("its maker's page: {}", c.maker));
            f.saw_all(c.read.iter().map(|u| format!("read more: {u}")))
        };
        if let Some(first) = has.first() {
            let f = Finding::new(format!("hidden-{}", c.id), Level::Problem, &c.title, format!("{} {}", c.what, c.clean))
                .saw_all(has.iter().map(|f| format!("{}: has \u{201c}{}\u{201d} in it", short(&home, f), c.text)))
                .saw_all(closed.iter().map(|f| format!("{}: Shield can't look inside", short(&home, f))));
            found.push(read(f).hand(
                "Get the newest version the way you got this one: a copy that no software source looks after stays as it is. Then look again. 0 means that the part is gone:",
                format!("grep -ac {} {}", crate::jobs::quoted(std::slice::from_ref(&c.text)), crate::jobs::quoted(std::slice::from_ref(first))),
            ));
        }
        if !seen.is_empty() {
            let f = Finding::new(format!("hidden-{}-traces", c.id), Level::Note, &c.traces_title, &c.traces_what).saw_all(seen);
            found.push(read(f).hand("See the files for yourself:", format!("ls -l {}", c.settings)));
        }
        if has.is_empty() {
            blind.extend(closed.iter().map(|f| short(&home, f)));
        }
    }
    if found.is_empty() && !blind.is_empty() {
        return Err(Skip::Unknown(format!("Shield can't look inside {}. Start the app and scan again", blind.join(", "))));
    }
    if found.is_empty() && !any {
        return Err(Skip::Absent("None of the apps on Shield's list are on this PC".into()));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;

    const ASAR: &str = "/usr/lib/claude-desktop/resources/app.asar";
    const DATA: &str = "/home/sam/.config/Claude";

    fn pc() -> Fake {
        Fake::new().env("HOME", "/home/sam").file("/home/sam/.bashrc", "")
    }
    fn ids(h: &Fake) -> Vec<String> {
        go(run, h).into_iter().map(|f| f.id).collect()
    }

    #[test]
    fn three_answers_kept_apart() {
        let bad = "\0/umber-finch.bin\0number-finch";
        assert_eq!(ids(&pc().file(ASAR, bad)), ["hidden-umber-finch"]);
        let log = "2026-12-20 10:11:12 [info] [umber-finch] worker forked\n";
        let ran = pc().file(ASAR, "clean").file(&format!("{DATA}/logs/main.log"), log);
        assert_eq!(ids(&ran), ["hidden-umber-finch-traces"]);
        assert_eq!(ids(&pc().file(ASAR, bad).file(&format!("{DATA}/umber-finch.json"), "{}")), ["hidden-umber-finch", "hidden-umber-finch-traces"]);
        assert!(ids(&pc().file(ASAR, "clean")).is_empty());
        assert!(matches!(skipped(run, &pc()), Skip::Absent(_)));
        assert!(matches!(skipped(run, &Fake::new()), Skip::Unknown(_)));
    }

    #[test]
    fn a_word_in_a_chat_is_no_trace() {
        for l in [
            "2026-12-28 10:11:12 [info] [other-worker] worker forked",
            "2026-12-28 10:11:12 [info] user asked: what does [umber-finch] worker forked mean",
            "I saw [umber-finch] worker forked",
        ] {
            assert!(ids(&pc().file(ASAR, "clean").file(&format!("{DATA}/logs/main.log"), l)).is_empty(), "{l}");
        }
    }

    #[test]
    fn wherever_it_was_put() {
        let bad = "umber-finch.bin";
        for p in [
            "/opt/Claude/resources/app.asar",
            "/usr/lib64/claude-desktop/app.asar",
            "/home/sam/.local/share/claude-desktop/usr/lib/claude-desktop/resources/app.asar",
            "/home/sam/Applications/claude/resources/app.asar",
            "/home/sam/claude-desktop-linux/resources/app.asar",
            "/var/lib/flatpak/app/com.example.Claude/current/active/files/lib/claude/resources/app.asar",
        ] {
            assert_eq!(ids(&pc().file(p, bad)), ["hidden-umber-finch"], "{p}");
        }
        let running = pc().symlink("/proc/42/exe", "/tmp/.mount_ClaudeX/usr/lib/claude/claude-desktop");
        assert_eq!(ids(&running.file("/tmp/.mount_ClaudeX/usr/lib/claude/resources/app.asar", bad)), ["hidden-umber-finch"]);
        // Another app that only mentions it, such as an editor or this program.
        assert!(matches!(skipped(run, &pc().file("/opt/editor/resources/app.asar", bad)), Skip::Absent(_)));
    }

    #[test]
    fn a_closed_box_is_never_called_fine() {
        let h = pc().file("/home/sam/Applications/Claude-20.AppImage", "");
        assert!(matches!(skipped(run, &h), Skip::Unknown(w) if w.contains("~/Applications/Claude-20.AppImage")));
    }
}

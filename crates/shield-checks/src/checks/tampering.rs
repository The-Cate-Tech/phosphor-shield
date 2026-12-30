// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Signs that someone was already here. None of them is proof, and Shield says so.

use super::{Answer, Ctx, Skip};
use crate::{deep, Finding, Level};

const NOW_WHAT: &str = "Before you change anything: disconnect the PC from the network, change your important passwords from another device, and ask someone who knows Linux. The surest way back is a fresh install.";

pub fn run(c: &Ctx) -> Answer {
    let h = c.h;
    if h.list("/proc").is_none() {
        return Err(Skip::Unknown("The list of running programs can't be read".into()));
    }
    let mut found = vec![];
    if let Some(t) = h.read("/etc/ld.so.preload").filter(|t| !t.trim().is_empty()) {
        found.push(
            Finding::new("preload", Level::Serious, "Something slips itself into every program", format!("The file /etc/ld.so.preload makes every program load extra code. Almost nothing honest uses it; programs that hide from you do. {NOW_WHAT}"))
                .saw_all(t.lines().map(|l| format!("/etc/ld.so.preload: {l}")))
                .hand("See which package each file named there belongs to. \u{201c}Not owned\u{201d} is a bad sign:", "xargs -a /etc/ld.so.preload rpm -qf"),
        );
    }
    // An ordinary account sees its own programs; look deeper sees them all.
    let mut temp = deep::running(h);
    if let Some(d) = &c.o.deep {
        temp.extend(d.from_temp.iter().filter(|l| !temp.contains(l)).cloned().collect::<Vec<_>>());
    }
    if !temp.is_empty() {
        found.push(
            Finding::new("runs-from-temp", Level::Problem, "A program runs from a temporary folder", "Installed programs live elsewhere. An installer or something you're building may do this for a while. If you don't know it, it may not be yours: crypto miners often start this way.")
                .saw_all(temp)
                .hand("See everything that does:", "sudo ls -l /proc/*/exe 2>/dev/null | grep -E ' (/var)?/tmp/| /dev/shm/'"),
        );
    }
    let Some(d) = &c.o.deep else {
        return if found.is_empty() {
            Err(Skip::Unknown("Nothing odd so far. Altered programs and hidden ways to become administrator can only be seen by an administrator. Look deeper to check them.".into()))
        } else {
            Ok(found)
        };
    };
    if !d.altered.is_empty() {
        found.push(
            Finding::new("altered-programs", Level::Serious, "Programs of the system aren't what Rocky delivered", format!("These files differ from the package they came with. A failing drive or a hand-made change can do that, and so can an intruder who wants to stay. {NOW_WHAT}"))
                .saw_all(d.altered.iter().take(40).cloned())
                .hand("Check one of the packages yourself. A 5 in the third place means the content changed:", "sudo rpm -V sudo openssh-server"),
        );
    }
    if !d.stray_root.is_empty() {
        found.push(
            Finding::new("stray-root", Level::Problem, "Programs that always run as administrator came from no package", "Such a program gives whoever starts it an administrator's power. Rocky's own are known and looked after. These were put here by hand or by an installer outside dnf.")
                .saw_all(d.stray_root.iter().take(40).cloned())
                .hand("See who put it there and when:", format!("ls -l --time-style=long-iso {}", crate::jobs::quoted(&d.stray_root[..1])))
                .careful("If nothing you use needs it, take only that power away. The program itself stays:", &format!("sudo chmod u-s {}", crate::jobs::quoted(&d.stray_root[..1])), &format!("sudo chmod u+s {}", crate::jobs::quoted(&d.stray_root[..1]))),
        );
    }
    if !d.open_files.is_empty() {
        found.push(
            Finding::new(
                "open-system-files",
                Level::Problem,
                "Every account may change some system files",
                "Whoever changes them decides what other people, or the system itself, run.",
            )
            .saw_all(d.open_files.iter().take(40).cloned())
            .careful(
                "Take that right away from one of them:",
                &format!("sudo chmod o-w {}", crate::jobs::quoted(&d.open_files[..1])),
                &format!("sudo chmod o+w {}", crate::jobs::quoted(&d.open_files[..1])),
            ),
        );
    }
    if found.is_empty() && !d.missed.is_empty() {
        return Err(Skip::Unknown(format!("Nothing odd in what could be read. Not read: {}", d.missed.join("; "))));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::deep::Deep;
    use crate::host::Fake;
    use crate::Options;

    #[test]
    fn signs() {
        let clean = Fake::new().file("/proc/1/comm", "systemd").file("/etc/ld.so.preload", "\n");
        assert!(matches!(skipped(run, &clean), Skip::Unknown(_)));
        let deep = |d: Deep| look(run, &clean, &Options { deep: Some(d) });
        assert!(deep(Deep::default()).is_empty());
        let v = |s: &str| vec![s.to_string()];
        let f = deep(Deep {
            altered: v("/usr/bin/sudo (changed)"),
            stray_root: v("/usr/local/bin/x y"),
            open_files: v("/etc/x"),
            from_temp: v("a: /tmp/a"),
            ..Default::default()
        });
        assert_eq!(f.len(), 4);
        let missed = run(&Ctx { h: &clean, o: &Options { deep: Some(Deep { missed: v("x"), ..Default::default() }) } });
        assert!(matches!(missed, Err(Skip::Unknown(_))));
        assert_eq!(go(run, &clean.file("/etc/ld.so.preload", "/lib/x.so\n"))[0].level, Level::Serious);
    }
}

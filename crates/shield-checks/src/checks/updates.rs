// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Security updates that are waiting, from the lists dnf already fetched.

use super::{Answer, Ctx, Skip};
use crate::{many, version, Finding, Host, Job, Level};

const LISTS: &str = "/var/cache/dnf";
const DAY: u64 = 86400;

/// How long ago dnf last fetched its lists. Without fresh ones, "no updates" means nothing.
fn looked(h: &dyn Host) -> Option<u64> {
    let names = h.list(LISTS)?;
    names.iter().filter(|n| n.starts_with("baseos") && n.ends_with(".solv")).filter_map(|n| h.age(&format!("{LISTS}/{n}"))).min()
}

/// `RLSA-2026:1 Important/Sec. glibc-2.39-1.x86_64`
fn advisory(l: &str) -> Option<(String, String, String)> {
    let mut w = l.split_whitespace();
    let (id, kind, package) = (w.next()?, w.next()?, w.next()?);
    let level = kind.strip_suffix("/Sec.")?;
    Some((level.to_string(), id.to_string(), package.to_string()))
}

pub fn run(c: &Ctx) -> Answer {
    let h = c.h;
    let mut found = vec![];
    let old = match looked(h) {
        None => {
            return Err(Skip::Unknown("dnf hasn't fetched its lists on this PC yet, or they can't be read. In a terminal: sudo dnf makecache".into()))
        }
        Some(s) => s / DAY,
    };
    if old >= 7 {
        found.push(
            Finding::new(
                "lists-old",
                Level::Problem,
                format!("This PC hasn't looked for updates in {old} days"),
                "Shield reads the lists that dnf fetched last. Security updates that came out since then don't show up, here or in the check for them.",
            )
            .fix("Look for updates now", "Fetches the lists from the software sources this PC already uses. Installs nothing.", Job::LookForUpdates),
        );
    }
    // Without -C this would go to the internet.
    let o = match h.run(&["dnf", "-q", "-C", "updateinfo", "list", "--security", "--updates"]) {
        Ok(o) if o.ok() => o,
        Ok(o) => return Err(Skip::Unknown(format!("dnf couldn't say: {}", o.err.lines().last().unwrap_or("no reason given").trim()))),
        Err(e) => return Err(Skip::Unknown(format!("dnf {e}"))),
    };
    let mut all: Vec<_> = o.out.lines().filter_map(advisory).collect();
    if all.is_empty() {
        return Ok(found);
    }
    let rank = |l: &str| ["Critical", "Important", "Moderate", "Low"].iter().position(|x| *x == l).unwrap_or(4);
    all.sort_by_key(|a| (rank(&a.0), a.2.clone()));
    let mut ids: Vec<(String, String)> = all.iter().map(|a| (a.0.clone(), a.1.clone())).collect();
    ids.sort();
    ids.dedup();
    let of = |l: &str| ids.iter().filter(|i| i.0 == l).count();
    let (critical, important) = (of("Critical"), of("Important"));
    let level = if critical > 0 {
        Level::Serious
    } else if important > 0 {
        Level::Problem
    } else {
        Level::Note
    };
    let parts: Vec<String> = [(critical, "critical"), (important, "important"), (ids.len() - critical - important, "smaller")]
        .iter()
        .filter(|p| p.0 > 0)
        .map(|p| format!("{} {}", p.0, p.1))
        .collect();
    let packages: std::collections::BTreeSet<_> = all.iter().map(|a| &a.2).collect();
    let shown = 40;
    let mut f = Finding::new(
        "security-updates",
        level,
        format!("{} waiting", many(ids.len(), "security fix").replace("fixs", "fixes")),
        format!(
            "Rocky found and fixed holes in software on this PC: {}. The fixes are ready but not installed. This is the most useful thing on the whole list.",
            parts.join(", ")
        ),
    )
    .saw_all(all.iter().take(shown).map(|a| format!("{:<10} {}  {}", a.0, a.1, a.2)));
    if all.len() > shown {
        f = f.saw(format!("and {} more", all.len() - shown));
    }
    found.push(
        f.fix(
            "Install the security updates",
            format!("Installs newer versions of {}, and what they need. Your files and settings stay.", many(packages.len(), "package")),
            Job::InstallSecurityUpdates,
        )
        .hand("Or install every update, not only these. That's what Rocky tests together:", "sudo dnf upgrade --refresh"),
    );
    Ok(found)
}

/// An update only protects once it's running.
pub fn restart(c: &Ctx) -> Answer {
    let h = c.h;
    let running = h.read("/proc/sys/kernel/osrelease").ok_or(Skip::Unknown("The running kernel's version can't be read".into()))?;
    let running = running.trim();
    let mut there: Vec<String> =
        h.list("/lib/modules").unwrap_or_default().into_iter().filter(|k| h.exists(&format!("/lib/modules/{k}/vmlinuz"))).collect();
    if there.is_empty() {
        return Err(Skip::Absent("No kernel is installed here, as in a container".into()));
    }
    // Kernels from another source have their own numbers: compare only within a family.
    let family = |k: &str| {
        k.rsplit_once('-')
            .and_then(|(_, r)| r.split_once(".el"))
            .map(|x| x.1.split(['.', '_']).filter(|p| p.parse::<u32>().is_err()).collect::<Vec<_>>().join("."))
    };
    there.retain(|k| family(k) == family(running));
    there.sort_by(|a, b| version::compare(a, b));
    let Some(newest) = there.last().filter(|n| version::compare(n, running).is_gt()) else { return Ok(vec![]) };
    Ok(vec![Finding::new(
        "restart-waiting",
        Level::Problem,
        "A newer kernel is installed but not running",
        "The kernel is the core of the system. Until you restart, this PC still runs the old one, with the holes the new one closes.",
    )
    .saw(format!("running: {running}"))
    .saw(format!("installed: {newest}"))
    .hand("With an NVIDIA card, first look whether its driver is ready for the new kernel. If you use Phosphor Doctor:", "phosphor-doctor scan")
    .hand("Save your work, then restart:", "systemctl reboot")])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;

    const Q: &str = "dnf -q -C updateinfo list --security --updates";
    fn pc(age: u64, out: &str) -> Fake {
        Fake::new().aged("/var/cache/dnf/baseos.solv", age).cmd(Q, 0, out)
    }

    #[test]
    fn counts_fixes_not_packages() {
        let t = "RLSA-2026:1 Important/Sec. glibc-2.39-1.x86_64\nRLSA-2026:1 Important/Sec. glibc-common-2.39-1.x86_64\nRLSA-2026:2 Moderate/Sec.  glib2-2.80-1.x86_64\nRLBA-2026:3 bugfix tzdata-1\n";
        let f = go(run, &pc(3600, t));
        assert_eq!((f.len(), f[0].level), (1, Level::Problem));
        assert_eq!(f[0].title, "2 security fixes waiting");
        assert!(f[0].what.contains("1 important, 1 smaller") && f[0].fixes[0].changes.contains("3 packages"));
        assert_eq!(go(run, &pc(0, "RLSA-1 Critical/Sec. a-1\n"))[0].level, Level::Serious);
        assert_eq!(go(run, &pc(0, "RLSA-1 Critical/Sec. a-1\n"))[0].title, "1 security fix waiting");
    }

    #[test]
    fn old_lists_are_no_good_news() {
        let f = go(run, &pc(9 * DAY, ""));
        assert_eq!((f.len(), f[0].id.as_str()), (1, "lists-old"));
        assert!(go(run, &pc(DAY, "")).is_empty());
        assert!(matches!(skipped(run, &Fake::new().cmd(Q, 0, "")), Skip::Unknown(_)));
    }

    #[test]
    fn a_kernel_that_waits() {
        let k = |v: &str| format!("/lib/modules/{v}/vmlinuz");
        let h = |run: &str, more: &str| Fake::new().file("/proc/sys/kernel/osrelease", run).file(&k(run), "").file(&k(more), "");
        assert_eq!(go(restart, &h("6.12.0-264.16.1.el10_3.x86_64", "6.12.0-264.29.1.el10_3.x86_64")).len(), 1);
        assert!(go(restart, &h("6.12.0-264.29.1.el10_3.x86_64", "6.12.0-264.16.1.el10_3.x86_64")).is_empty());
        // From 10.2 to 10.3 is the same family; ELRepo's kernel isn't.
        assert_eq!(go(restart, &h("6.12.0-211.1.1.el10_2.x86_64", "6.12.0-264.29.1.el10_3.x86_64")).len(), 1);
        assert!(go(restart, &h("6.12.0-264.29.1.el10_3.x86_64", "7.1.2-1.el10.elrepo.x86_64")).is_empty());
    }
}

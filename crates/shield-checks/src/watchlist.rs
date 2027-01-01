// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Known holes that deserve their own words: ones in use right now, ones without an
//! update yet, and ones that depend on how this PC is set up. The list is data
//! (data/watchlist.json), looked over every week, and built into the program: it arrives
//! as a signed update like everything else, and Shield never fetches it (D15). A rule can
//! only look and explain. What Shield itself may do stays in jobs.rs.

use crate::checks::{Answer, Ctx, Skip};
use crate::{jobs, version, ByHand, Finding, Host, Job, Level};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watchlist {
    pub format: u32,
    pub date: String,
    pub rules: Vec<Rule>,
    /// Parts that an app brought along without telling people (D26).
    #[serde(default)]
    pub components: Vec<Component>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub id: String,
    pub added: String,
    pub app: String,
    /// Small letters. A folder or program with one of these in its name is this app.
    pub names: Vec<String>,
    /// The file in the app to look in, and the text that gives the part away.
    pub file: String,
    pub text: String,
    pub title: String,
    pub what: String,
    /// Which versions no longer have it, as a sentence. Shield looks for the text, never at
    /// the version: higher numbers from another channel can still have the part.
    pub clean: String,
    /// The app's settings folder.
    pub settings: String,
    pub traces: Vec<Trace>,
    pub traces_title: String,
    pub traces_what: String,
    /// The maker's own statement.
    pub maker: String,
    /// What others found out.
    pub read: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Trace {
    File { path: String, means: String },
    Line { folder: String, ending: String, pattern: String, means: String },
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Rule {
    pub id: String,
    pub added: String,
    pub title: String,
    pub what: String,
    pub level: Option<Level>,
    pub cves: Vec<String>,
    /// The package it's in. Or `running_kernel`: what counts is the kernel in use.
    pub package: String,
    pub running_kernel: bool,
    /// The first version without it, for each main version of Rocky.
    pub fixed: BTreeMap<String, String>,
    /// No fixed version yet: the newest one known to have it. Newer ones aren't accused.
    pub bad_up_to: BTreeMap<String, String>,
    /// All of these must be true as well.
    pub needs: Vec<Need>,
    /// Rocky's own number for the fix.
    pub advisory: String,
    pub read: Vec<String>,
    pub by_hand: Vec<ByHand>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Need {
    Installed(String),
    UnitOn(String),
    Line { files: Vec<String>, pattern: String },
}

pub fn list() -> Watchlist {
    serde_json::from_str(include_str!("../../../data/watchlist.json")).expect("the watchlist is checked by a test")
}

/// Days since 1970 of `2026-12-30`.
pub fn day(date: &str) -> Option<i64> {
    let v: Vec<i64> = date.split('-').filter_map(|p| p.parse().ok()).collect();
    let [y, m, d] = v[..] else { return None };
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then_some(())?;
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    Some(365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468)
}

/// `10` on Rocky 10.3. Other systems number their packages differently.
pub fn main_version(h: &dyn Host) -> Option<String> {
    let t = h.read("/etc/os-release")?;
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim_matches('"').to_string());
    let like = format!("{} {}", get("ID=")?, get("ID_LIKE=").unwrap_or_default());
    like.split_whitespace().any(|w| w == "rhel").then(|| get("VERSION_ID=")?.split('.').next().map(String::from)).flatten()
}

fn installed(h: &dyn Host, package: &str) -> Result<Option<String>, Skip> {
    match h.run(&["rpm", "-q", "--qf", "%{EPOCH}:%{VERSION}-%{RELEASE}\n", package]) {
        Ok(o) if o.ok() => {
            // Several at once (32-bit next to 64-bit): the oldest one is the weak spot.
            let mut v: Vec<&str> = o.out.lines().filter(|l| !l.is_empty()).collect();
            v.sort_by(|a, b| version::compare(a, b));
            Ok(v.first().map(|s| s.to_string()))
        }
        Ok(o) if o.both().contains("not installed") => Ok(None),
        Ok(o) => Err(Skip::Unknown(format!("The list of installed software can't be read: {}", o.both().lines().next().unwrap_or("")))),
        Err(e) => Err(Skip::Unknown(format!("rpm {e}"))),
    }
}

/// The version in question, when it has the hole.
fn weak(h: &dyn Host, r: &Rule, main: &str) -> Result<Option<String>, Skip> {
    let have = if r.running_kernel {
        let k = h.read("/proc/sys/kernel/osrelease").ok_or(Skip::Unknown("The running kernel's version can't be read".into()))?;
        // Only Rocky's own kernels carry Rocky's numbers.
        let k = k.trim().trim_end_matches("+debug").trim_end_matches("+rt");
        let Some(k) = k.strip_suffix(".x86_64").or(k.strip_suffix(".aarch64")).filter(|k| k.contains(&format!(".el{main}"))) else { return Ok(None) };
        k.to_string()
    } else {
        let Some(v) = installed(h, &r.package)? else { return Ok(None) };
        v
    };
    let bad = match (r.fixed.get(main), r.bad_up_to.get(main)) {
        (Some(f), _) => version::compare(&have, f).is_lt(),
        (_, Some(b)) => version::compare(&have, b).is_le(),
        _ => false,
    };
    Ok(bad.then_some(have))
}

fn holds(h: &dyn Host, n: &Need) -> Result<Option<String>, Skip> {
    match n {
        Need::Installed(p) => Ok(installed(h, p)?.map(|v| format!("{p} {v} is installed"))),
        Need::UnitOn(u) => Ok(jobs::units(h, &[u]).iter().any(|u| u.active || u.boot).then(|| format!("{u} is on"))),
        Need::Line { files, pattern } => {
            let re = Regex::new(pattern).map_err(|e| Skip::Unknown(e.to_string()))?;
            for f in files.iter().flat_map(|f| expand(h, f)) {
                if let Some(l) = h.read(&f).unwrap_or_default().lines().find(|l| re.is_match(l)) {
                    return Ok(Some(format!("{f}: {}", l.trim())));
                }
            }
            Ok(None)
        }
    }
}

/// `/etc/x.d/*.conf`: a star in the file's name only.
fn expand(h: &dyn Host, f: &str) -> Vec<String> {
    let Some((dir, name)) = f.rsplit_once('/') else { return vec![] };
    let Some((a, b)) = name.split_once('*') else { return vec![f.to_string()] };
    h.list(dir).unwrap_or_default().into_iter().filter(|n| n.starts_with(a) && n.ends_with(b)).map(|n| format!("{dir}/{n}")).collect()
}

fn look(h: &dyn Host, r: &Rule, main: &str) -> Result<Option<Finding>, Skip> {
    let Some(have) = weak(h, r, main)? else { return Ok(None) };
    let have = have.trim_start_matches("(none):").trim_start_matches("0:");
    let mut seen = vec![format!("{} {have}", if r.running_kernel { "running kernel" } else { &r.package })];
    for n in &r.needs {
        match holds(h, n)? {
            Some(l) => seen.push(l),
            None => return Ok(None),
        }
    }
    let mut f = Finding::new(format!("known-{}", r.id), r.level.unwrap_or(Level::Problem), &r.title, &r.what).saw_all(seen);
    f = f.saw(format!("{}{}", r.cves.join(", "), if r.advisory.is_empty() { String::new() } else { format!(", fixed by {}", r.advisory) }));
    if let Some(fixed) = r.fixed.get(main) {
        f = f.saw(format!("fixed in {fixed}"));
        let ready = r.running_kernel
            && h.list("/lib/modules").unwrap_or_default().iter().any(|k| k.contains(&format!(".el{main}")) && version::compare(k, fixed).is_ge());
        if ready {
            f.what.push_str(" The fixed kernel is already installed. It takes over when you restart.");
            f = f.hand("Save your work, then restart:", "systemctl reboot");
        } else {
            f = f.fix(
                "Install the security updates",
                "Installs every update that fixes a security hole, this one too. Restart afterwards.",
                Job::InstallSecurityUpdates,
            );
        }
    }
    f.by_hand.extend(r.by_hand.iter().cloned());
    if !r.read.is_empty() {
        f = f.saw_all(r.read.iter().map(|u| format!("read more: {u}")));
    }
    Ok(Some(f))
}

/// The list helps only while it's looked after.
const OLD: i64 = 45;

pub fn run(c: &Ctx) -> Answer {
    let w = list();
    let Some(main) = main_version(c.h) else {
        return Err(Skip::Unknown("The list is made for Rocky Linux, RHEL and AlmaLinux 10. This is another system.".into()));
    };
    let mut found = vec![];
    for r in &w.rules {
        found.extend(look(c.h, r, &main)?);
    }
    let days = c.h.now() as i64 / 86400 - day(&w.date).unwrap_or(0);
    if days > OLD {
        found.push(
            Finding::new(
                "old-watchlist",
                Level::Note,
                "Shield's list of known holes is old",
                format!("It was last looked over {days} days ago, on {}. Newer holes aren't on it. The check for security updates doesn't depend on this list.", w.date),
            )
            .hand("Get the newest Shield:", "sudo dnf upgrade --refresh phosphor-shield"),
        );
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::go;
    use crate::host::Fake;
    use crate::Risk;

    /// Everything a person could get wrong when adding a rule on a Wednesday evening.
    #[test]
    fn the_list_is_in_order() {
        let w = list();
        assert_eq!(w.format, 1);
        assert!(day(&w.date).is_some());
        let mut ids = std::collections::HashSet::new();
        let cve = Regex::new(r"^CVE-\d{4}-\d{4,}$").unwrap();
        for r in &w.rules {
            let id = &r.id;
            assert!(ids.insert(id), "{id} is there twice");
            assert_eq!(crate::slug(id), *id);
            assert!(day(&r.added).is_some_and(|d| d <= day(&w.date).unwrap()), "{id}: added");
            assert!(r.title.len() > 10 && r.title.len() < 90 && !r.title.ends_with('.') && r.what.len() > 40, "{id}: words");
            assert!(r.level.is_some() && !r.cves.is_empty(), "{id}: level and CVE");
            assert!(r.cves.iter().all(|c| cve.is_match(c)), "{id}: CVE");
            assert!(r.running_kernel != !r.package.is_empty(), "{id}: a package or the kernel");
            assert!(r.fixed.is_empty() != r.bad_up_to.is_empty(), "{id}: fixed or bad_up_to, not both");
            assert!(r.fixed.values().chain(r.bad_up_to.values()).all(|v| v.contains(".el")), "{id}: version");
            assert!(r.fixed.is_empty() || r.advisory.starts_with("RL"), "{id}: Rocky's number for the fix");
            assert!(!r.read.is_empty() && r.read.iter().all(|u| u.starts_with("https://")), "{id}: where it's from");
            assert!(!r.fixed.is_empty() || !r.by_hand.is_empty(), "{id}: something to do about it");
            for n in &r.needs {
                if let Need::Line { pattern, .. } = n {
                    Regex::new(pattern).unwrap();
                }
            }
            r.by_hand.iter().for_each(crate::checks::testing::fair_warning);
        }
    }

    #[test]
    fn the_hidden_parts_are_in_order() {
        let w = list();
        let mut ids = std::collections::HashSet::new();
        for c in &w.components {
            let id = &c.id;
            assert!(ids.insert(id) && crate::slug(id) == *id, "{id}");
            assert!(day(&c.added).is_some_and(|d| d <= day(&w.date).unwrap()), "{id}: added");
            assert!(!c.names.is_empty() && c.names.iter().all(|n| n.len() > 3 && *n == n.to_lowercase()), "{id}: names");
            assert!(c.text.len() > 8 && !c.file.contains('/'), "{id}: what to look for");
            for t in [&c.title, &c.traces_title] {
                assert!(t.len() > 10 && t.len() < 90 && !t.ends_with('.') && t.contains(&c.app), "{id}: {t}");
            }
            assert!([&c.what, &c.traces_what, &c.clean].iter().all(|t| t.len() > 40 && t.ends_with('.')), "{id}: words");
            assert!(c.settings.starts_with("~/") && !c.settings.contains(' '), "{id}: settings");
            // Both sides, always: nobody is accused on one report, and the maker gets heard.
            assert!(!c.read.is_empty() && c.read.iter().chain([&c.maker]).all(|u| u.starts_with("https://")), "{id}: both sides");
            for t in &c.traces {
                if let Trace::Line { pattern, .. } = t {
                    assert!(pattern.starts_with('^'), "{id}: a word in the middle of a line proves nothing");
                    Regex::new(pattern).unwrap();
                }
            }
        }
    }

    fn rocky() -> Fake {
        Fake::new().file("/etc/os-release", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.3\"\n")
    }
    fn rule(id: &str) -> Rule {
        list().rules.into_iter().find(|r| r.id == id).unwrap()
    }
    const Q: &str = "rpm -q --qf %{EPOCH}:%{VERSION}-%{RELEASE}\n ";

    #[test]
    fn a_fixed_package_is_left_in_peace() {
        let r = rule("glibc-output-charset");
        let at = |v: &str| look(&rocky().cmd(&format!("{Q}glibc"), 0, v), &r, "10").ok().unwrap();
        let f = at("(none):2.39-147.el10_3\n").unwrap();
        assert_eq!((f.level, f.fixes.len()), (Level::Serious, 1));
        assert!(at("(none):2.39-147.el10_3.2\n").is_none());
        // One old copy next to a new one is still a hole.
        assert!(at("(none):2.39-147.el10_3.2\n(none):2.39-147.el10_3\n").is_some());
        assert!(look(&rocky().cmd(&format!("{Q}glibc"), 0, "(none):2.34-1.el9\n"), &r, "9").ok().unwrap().is_none());
    }

    #[test]
    fn the_kernel_that_runs_is_the_one_that_counts() {
        let r = rule("kernel-bpf-reuseport");
        let old = rocky().file("/proc/sys/kernel/osrelease", "6.12.0-264.16.1.el10_3.x86_64\n");
        assert_eq!(look(&old, &r, "10").ok().unwrap().unwrap().fixes.len(), 1);
        let waiting = old.file("/lib/modules/6.12.0-264.29.1.el10_3.x86_64/vmlinuz", "");
        let f = look(&waiting, &r, "10").ok().unwrap().unwrap();
        assert!(f.fixes.is_empty() && f.by_hand[0].command == "systemctl reboot");
        for fine in ["6.12.0-264.27.1.el10_3.x86_64", "6.19.2-1.el9.elrepo.x86_64"] {
            assert!(look(&rocky().file("/proc/sys/kernel/osrelease", fine), &r, "10").ok().unwrap().is_none(), "{fine}");
        }
    }

    #[test]
    fn a_hole_without_an_update_says_what_to_do_instead() {
        let r = rule("rsyslog-emergency-broadcast");
        let unit = "systemctl show --no-pager -p Id,LoadState,ActiveState,UnitFileState -- rsyslog.service";
        let pc = |v: &str, line: &str| {
            rocky()
                .cmd(&format!("{Q}rsyslog"), 0, v)
                .cmd(unit, 0, "Id=rsyslog.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n")
                .file("/etc/rsyslog.conf", line)
        };
        let bad = "*.emerg                action(type=\"omusrmsg\" users=\"*\")\n";
        let f = look(&pc("(none):8.2604.0-5.el10_3.4", bad), &r, "10").ok().unwrap().unwrap();
        assert!(f.fixes.is_empty() && f.by_hand[0].risk == Risk::Careful && !f.by_hand[0].undo.is_empty());
        assert!(look(&pc("(none):8.2604.0-5.el10_3.4", &format!("#{bad}")), &r, "10").ok().unwrap().is_none());
        assert!(look(&pc("(none):8.2604.0-5.el10_3.5", bad), &r, "10").ok().unwrap().is_none(), "a newer build isn't accused");
    }

    #[test]
    fn an_old_list_says_so() {
        let mut h = rocky();
        for p in ["glibc", "rsyslog", "sssd-common"] {
            h = h.cmd(&format!("{Q}{p}"), 1, &format!("package {p} is not installed\n"));
        }
        h = h.file("/proc/sys/kernel/osrelease", "6.12.0-999.1.1.el10_9.x86_64");
        h.time = day(&list().date).unwrap() as u64 * 86400;
        assert!(go(run, &h).is_empty());
        h.time += 46 * 86400;
        assert_eq!(go(run, &h)[0].id, "old-watchlist");
    }

    #[test]
    fn days() {
        assert_eq!(day("1970-01-01"), Some(0));
        assert_eq!(day("2026-12-31"), Some(1_798_675_200 / 86400));
        assert_eq!(day("soon"), None);
    }
}

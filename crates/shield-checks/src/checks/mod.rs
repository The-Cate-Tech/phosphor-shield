// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! The checks. Each one looks at a single part of the PC and only reads.

pub mod accounts;
pub mod apps;
pub mod components;
pub mod containers;
pub mod network;
pub mod secrets;
pub mod services;
pub mod sources;
pub mod startup;
pub mod system;
pub mod tampering;
pub mod updates;

use crate::host::Host;
use crate::{watchlist, Checked, Finding, Options, Outcome, Scan};

pub struct Ctx<'a> {
    pub h: &'a dyn Host,
    pub o: &'a Options,
}

/// Why a check has nothing to report.
#[derive(Debug)]
pub enum Skip {
    Unknown(String),
    Absent(String),
}

pub type Answer = Result<Vec<Finding>, Skip>;

pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    /// Said when it looked and found nothing.
    pub fine: &'static str,
    /// Can see (more) with an administrator's password.
    pub deeper: bool,
    run: fn(&Ctx) -> Answer,
}

const fn check(id: &'static str, title: &'static str, fine: &'static str, deeper: bool, run: fn(&Ctx) -> Answer) -> Check {
    Check { id, title, fine, deeper, run }
}

pub const CHECKS: [Check; 24] = [
    check("updates", "Security updates", "None are waiting", false, updates::run),
    check("known", "Known holes on Shield's list", "None of them are on this PC", false, watchlist::run),
    check("restart", "Waiting for a restart", "The newest kernel is running", false, updates::restart),
    check("firewall", "Firewall", "On, and nothing unusual is let in", true, network::firewall),
    check("reachable", "Programs the network can reach", "None", true, network::reachable),
    check("services", "Services you may not need", "None are on", false, services::run),
    check("remote", "Remote login (SSH)", "Its settings are sound", true, services::ssh),
    check("selinux", "SELinux", "Protecting", false, system::selinux),
    check("boot", "Secure Boot", "On", false, system::secure_boot),
    check("processor", "Processor weaknesses", "All known ones are covered", false, system::processor),
    check("firmware", "Firmware updates", "None are waiting", false, system::firmware),
    check("kernel", "Kernel protections", "All on", false, system::switches),
    check("crypto", "Encryption rules", "Old and broken encryption is refused", false, system::crypto),
    check("disk", "Drive encryption", "Your files are encrypted", false, system::disk),
    check("lock", "Screen lock", "Locks by itself", false, accounts::lock),
    check("accounts", "Accounts and passwords", "In order", true, accounts::run),
    check("sources", "Software sources", "Every one is signed", false, sources::run),
    check("packages", "Unsigned software", "Every package is signed", false, sources::packages),
    check("unmanaged", "Apps nobody updates", "Everything Shield knows to look at gets updates", false, apps::run),
    check("hidden", "Hidden parts in apps", "None of the known ones. That's no proof that one never ran", false, components::run),
    check("secrets", "Keys and passwords in your files", "Only you can read them", false, secrets::run),
    check("containers", "Docker", "Only administrators control it", false, containers::run),
    check("startup", "What starts by itself", "Nothing suspicious", false, startup::run),
    check("tampering", "Signs of tampering", "None", true, tampering::run),
];

fn one(c: &Check, ctx: &Ctx) -> (Checked, Vec<Finding>) {
    // A mistake in one check must not take the others with it.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (c.run)(ctx)));
    let (outcome, found) = match r {
        Ok(Ok(f)) if f.is_empty() => (Outcome::Fine(c.fine.into()), f),
        Ok(Ok(f)) => (Outcome::Found(f.len()), f),
        Ok(Err(Skip::Unknown(w))) => (Outcome::Unknown(w), vec![]),
        Ok(Err(Skip::Absent(w))) => (Outcome::Absent(w), vec![]),
        Err(_) => (Outcome::Unknown("This check stopped with a mistake of Shield's own. Please report it.".into()), vec![]),
    };
    let mut found: Vec<Finding> = found.into_iter().map(|f| Finding { check: c.id.into(), ..f }).collect();
    name_apart(&mut found);
    (Checked { id: c.id.into(), title: c.title.into(), outcome }, found)
}

/// Run every check side by side. `done` hears about each as it finishes.
pub fn scan(h: &dyn Host, o: &Options, done: &(dyn Fn(&Checked) + Sync)) -> Scan {
    let ctx = Ctx { h, o };
    let results: Vec<_> = std::thread::scope(|s| {
        let t: Vec<_> = CHECKS
            .iter()
            .map(|c| {
                let ctx = &ctx;
                s.spawn(move || {
                    let r = one(c, ctx);
                    done(&r.0);
                    r
                })
            })
            .collect();
        t.into_iter().filter_map(|t| t.join().ok()).collect()
    });
    let mut scan = Scan { deep: o.deep.is_some(), ..Default::default() };
    for (c, f) in results {
        scan.checks.push(c);
        scan.findings.extend(f);
    }
    scan.findings.sort_by_key(|f| f.level);
    scan
}

/// Two findings must never answer to the same name.
fn name_apart(found: &mut [Finding]) {
    let mut seen: std::collections::HashMap<String, usize> = Default::default();
    for f in found {
        let n = seen.entry(f.id.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            f.id = format!("{}-{n}", f.id);
        }
    }
}

pub fn scan_one(h: &dyn Host, o: &Options, id: &str) -> Option<(Checked, Vec<Finding>)> {
    Some(one(CHECKS.iter().find(|c| c.id == id)?, &Ctx { h, o }))
}

/// Commands that can lock someone out, stop the PC from starting or lose data. A test holds
/// every step by hand against this, so none can slip through without its warning (D14).
pub fn looks_extreme(command: &str) -> bool {
    const WORDS: [&str; 30] = [
        "rm ",
        "dd ",
        "mkfs",
        "wipefs",
        "fdisk",
        "parted",
        "cryptsetup",
        "luks",
        "grubby",
        "grub2",
        "dracut",
        "mokutil",
        "fwupdmgr update",
        "fwupdmgr install",
        "--firmware-setup",
        "chmod -R",
        "chown -R",
        "dnf remove",
        "dnf autoremove",
        "rpm -e",
        "passwd -l",
        "usermod",
        "userdel",
        "/etc/shadow",
        "/etc/sudoers",
        "visudo",
        "/etc/selinux",
        "/etc/fstab",
        "PasswordAuthentication",
        "--panic-on",
    ];
    let c = format!(" {command} ");
    WORDS.iter().any(|w| c.contains(&format!(" {w}")) || (w.starts_with('/') || w.starts_with("Pass")) && c.contains(w))
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::host::Fake;
    use crate::{ByHand, Job, Risk};

    pub fn look(run: fn(&Ctx) -> Answer, h: &Fake, o: &Options) -> Vec<Finding> {
        match run(&Ctx { h, o }) {
            Ok(f) => {
                f.iter().for_each(sound);
                f
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    pub fn go(run: fn(&Ctx) -> Answer, h: &Fake) -> Vec<Finding> {
        look(run, h, &Options::default())
    }
    pub fn skipped(run: fn(&Ctx) -> Answer, h: &Fake) -> Skip {
        run(&Ctx { h, o: &Options::default() }).expect_err("should not have an answer")
    }

    /// A step by hand carries the warning it deserves.
    pub fn fair_warning(b: &ByHand) {
        let c = &b.command;
        assert!(!b.why.is_empty() && !c.is_empty(), "{b:?}");
        assert_eq!(looks_extreme(c), b.risk == Risk::Extreme, "wrong warning for: {c}");
        if b.risk == Risk::Extreme {
            assert!(b.danger.len() > 60, "say what can go wrong: {c}");
            assert!(!b.undo.is_empty(), "say how to get back: {c}");
            assert!(!b.read.is_empty() && b.read.iter().all(|u| u.starts_with("https://")), "where to check first: {c}");
        }
        if b.risk == Risk::Careful {
            assert!(!b.undo.is_empty(), "how to take back: {c}");
        }
        assert!(!(c.contains("curl") || c.contains("wget")), "never fetch and run: {c}");
        assert!(!c.contains("setenforce 0") && !c.contains("disable --now firewalld"), "never weaken: {c}");
    }

    pub fn sound(f: &Finding) {
        f.by_hand.iter().for_each(fair_warning);
        assert!(!f.title.is_empty() && f.what.ends_with(['.', '?']), "{f:?}");
        for x in &f.fixes {
            x.job.valid().unwrap();
            assert!(!x.job.needs_root() || Job::parse(x.job.name(), &x.job.args()).is_ok());
        }
    }

    #[test]
    fn an_empty_pc_never_looks_safe() {
        let s = scan(&Fake::new(), &Options::default(), &|_| {});
        for c in &s.checks {
            assert!(!matches!(c.outcome, Outcome::Fine(_)), "{} says fine without looking", c.id);
        }
        assert_eq!(s.checks.len(), CHECKS.len());
    }

    #[test]
    fn extreme_commands_are_recognized() {
        for c in [
            "sudo grubby --update-kernel=ALL --x",
            "sudo rm -rf /x",
            "sudo fwupdmgr update",
            "sudo systemctl reboot --firmware-setup",
            "echo x | sudo tee /etc/sudoers.d/x",
            "sudo passwd -l mia",
        ] {
            assert!(looks_extreme(c), "{c}");
        }
        for c in
            ["systemctl reboot", "sudo dnf upgrade --security", "sudo systemctl disable --now cups.service", "fwupdmgr get-updates", "ls -l /etc/ssh"]
        {
            assert!(!looks_extreme(c), "{c}");
        }
    }
}

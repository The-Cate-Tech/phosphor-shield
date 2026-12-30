// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Where software comes from, and whether anyone vouches for it.

use super::{Answer, Ctx, Skip};
use crate::{many, Finding, Host, Job, Level};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Repo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub file: String,
    /// `None`: not said, so dnf's own setting counts.
    pub signed: Option<bool>,
    pub index_signed: bool,
    pub checks_site: bool,
}

fn yes(v: &str) -> bool {
    matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

pub fn repos(h: &dyn Host) -> Vec<Repo> {
    let mut all = vec![];
    for f in h.list("/etc/yum.repos.d").unwrap_or_default().iter().filter(|f| f.ends_with(".repo")) {
        let path = format!("/etc/yum.repos.d/{f}");
        let start = all.len();
        for l in h.read(&path).unwrap_or_default().lines().map(str::trim) {
            if let Some(id) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                all.push(Repo { id: id.into(), name: id.into(), enabled: true, file: path.clone(), checks_site: true, ..Default::default() });
                continue;
            }
            let (Some((k, v)), true) = (l.split_once('='), all.len() > start) else { continue };
            let r: &mut Repo = all.last_mut().unwrap();
            match k.trim() {
                "name" => r.name = v.trim().into(),
                "enabled" => r.enabled = yes(v),
                "gpgcheck" => r.signed = Some(yes(v)),
                "repo_gpgcheck" => r.index_signed = yes(v),
                "sslverify" => r.checks_site = yes(v),
                _ => {}
            }
        }
    }
    all.retain(|r| r.id != "main");
    all
}

pub fn run(c: &Ctx) -> Answer {
    let all = repos(c.h);
    if all.is_empty() {
        return Err(Skip::Unknown("The software sources can't be read".into()));
    }
    let main = c.h.read("/etc/dnf/dnf.conf").unwrap_or_default();
    // Rocky's dnf.conf says gpgcheck=1. Without that line, dnf doesn't check.
    let default =
        main.lines().filter_map(|l| l.trim().strip_prefix("gpgcheck")).filter_map(|l| l.trim().strip_prefix('=')).next_back().is_some_and(yes);
    let mut found = vec![];
    for r in all.iter().filter(|r| r.enabled) {
        // A signed index names each package's checksum, so its packages are vouched for too.
        let vouched = r.signed.unwrap_or(default) || r.index_signed;
        if vouched && r.checks_site {
            continue;
        }
        let (title, what) = if vouched {
            (
                format!("\u{201c}{}\u{201d} doesn't check which site it talks to", r.name),
                "Its packages are signed, but someone on the way can hide updates from you.",
            )
        } else {
            (format!("\u{201c}{}\u{201d} installs software nobody signed", r.name), "A signature proves that a package comes from who it says. Without the check, whoever controls that site or the way to it can install anything here, as administrator.")
        };
        found.push(
            Finding::new(format!("unsigned-source-{}", r.id), if vouched { Level::Note } else { Level::Problem }, title, what)
                .saw(format!("{}: [{}] {}", r.file, r.id, if vouched { "sslverify=0" } else { "gpgcheck=0" }))
                .fix(
                    "Stop using this source",
                    "What you installed from it stays, but gets no updates until you switch it back on.",
                    Job::DisableRepo { repo: r.id.clone() },
                )
                .hand(
                    "If you need it: look on its makers' page for their signing key and how to add it. This shows the source's settings:",
                    format!("cat {}", crate::jobs::quoted(std::slice::from_ref(&r.file))),
                ),
        );
    }
    Ok(found)
}

pub fn packages(c: &Ctx) -> Answer {
    let o =
        c.h.run(&["rpm", "-qa", "--qf", "%{NAME}\t%{VENDOR}\t%{RSAHEADER:pgpsig}\t%{DSAHEADER:pgpsig}\t%{SIGPGP:pgpsig}\t%{SIGGPG:pgpsig}\n"])
            .map_err(|e| Skip::Unknown(format!("rpm {e}")))?;
    let all: Vec<Vec<&str>> = o.out.lines().map(|l| l.split('\t').collect()).filter(|v: &Vec<&str>| v.len() == 6).collect();
    if !o.ok() || all.len() < 20 {
        return Err(Skip::Unknown("The list of installed software can't be read".into()));
    }
    let mut bare: Vec<String> = all
        .iter()
        .filter(|v| v[0] != "gpg-pubkey" && v[2..].iter().all(|s| *s == "(none)"))
        .map(|v| if v[1] == "(none)" { v[0].to_string() } else { format!("{} (says it's from {})", v[0], v[1]) })
        .collect();
    if bare.is_empty() {
        return Ok(vec![]);
    }
    bare.sort();
    Ok(vec![Finding::new("unsigned-packages", Level::Note, format!("{} without a signature", many(bare.len(), "package")), "Nobody vouches for these. That's normal for something you built or downloaded yourself. If you don't recognize one, find out what it is. They also get no updates by themselves.")
        .saw_all(bare.iter().take(60).cloned())
        .hand("Read about one of them. Put its name in place of the last word:", format!("rpm -qi {}", crate::jobs::quoted(&[bare[0].split(' ').next().unwrap_or("").to_string()])))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;

    #[test]
    fn signed_or_not() {
        let h = Fake::new()
            .file("/etc/dnf/dnf.conf", "[main]\ngpgcheck=1\n")
            .file("/etc/yum.repos.d/rocky.repo", "[baseos]\nname=Rocky\n[crb]\nenabled=0\ngpgcheck=0\n")
            .file("/etc/yum.repos.d/x.repo", "[bad]\nname=Bad one\ngpgcheck = 0\n[index]\ngpgcheck=0\nrepo_gpgcheck=1\n[site]\nsslverify=False\n");
        let f = go(run, &h);
        assert_eq!(f.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["unsigned-source-bad", "unsigned-source-site"]);
        assert_eq!((f[0].level, f[1].level), (Level::Problem, Level::Note));
        let h = Fake::new().file("/etc/yum.repos.d/x.repo", "[a]\n");
        assert_eq!(go(run, &h).len(), 1, "without gpgcheck=1 anywhere, nothing is checked");
    }

    #[test]
    fn unsigned_packages() {
        const Q: &str = "rpm -qa --qf %{NAME}\t%{VENDOR}\t%{RSAHEADER:pgpsig}\t%{DSAHEADER:pgpsig}\t%{SIGPGP:pgpsig}\t%{SIGGPG:pgpsig}\n";
        let good: String = (0..30).map(|n| format!("p{n}\tRocky\tRSA/SHA256\t(none)\t(none)\t(none)\n")).collect();
        assert!(go(packages, &Fake::new().cmd(Q, 0, &good)).is_empty());
        let f = go(
            packages,
            &Fake::new().cmd(
                Q,
                0,
                &format!("{good}mine\t(none)\t(none)\t(none)\t(none)\t(none)\ngpg-pubkey\t(none)\t(none)\t(none)\t(none)\t(none)\n"),
            ),
        );
        assert_eq!((f[0].title.as_str(), f[0].evidence.len()), ("1 package without a signature", 1));
        assert!(matches!(skipped(packages, &Fake::new().cmd(Q, 0, "")), Skip::Unknown(_)));
    }
}

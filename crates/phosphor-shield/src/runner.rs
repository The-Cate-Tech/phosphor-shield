// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Carries out a fix that a person agreed to: as root through the helper, or as you.

use crate::history::{changes, History};
use crate::text::now;
use shield_checks::deep::Deep;
use shield_checks::host::run_for;
use shield_checks::jobs::{perform, quoted, Job, Record};
use shield_checks::{scan_one, Finding, Host, Options, Outcome, Real, Scan, CHECKS};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const HELPER: &str = match option_env!("PHOSPHOR_SHIELD_HELPER") {
    Some(p) => p,
    None => "/usr/libexec/phosphor-shield-helper",
};

#[derive(Clone, Debug, Default)]
pub struct Done {
    pub worked: bool,
    pub output: String,
    pub id: String,
}

fn root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Ask for permission and run one helper job. On a terminal the password question
/// appears right there, also without a desktop and over SSH.
fn helper(args: &[String], terminal: bool) -> Result<serde_json::Value, String> {
    match Command::new(HELPER).arg("version").stdin(Stdio::null()).output() {
        Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == shield_checks::VERSION => {}
        Ok(_) => return Err("The part of Shield that makes fixes is from another version. Reinstall it: sudo dnf reinstall phosphor-shield".into()),
        Err(_) => {
            return Err(format!("The part of Shield that makes fixes isn't installed ({HELPER}). Reinstall it: sudo dnf reinstall phosphor-shield"))
        }
    }
    let with = |first: &[&str]| {
        let mut c = Command::new(first.first().copied().unwrap_or(HELPER));
        if !first.is_empty() {
            c.args(&first[1..]).arg(HELPER);
        }
        c.args(args).stdin(if terminal { Stdio::inherit() } else { Stdio::null() }).stderr(Stdio::piped()).stdout(Stdio::piped());
        c.spawn().and_then(|c| c.wait_with_output())
    };
    let mut o = if root() { with(&[]) } else { with(&["pkexec"]) };
    // polkit itself can be what's broken; then sudo asks for the same password. But a
    // wrong password or a "no" is an answer, and sudo must not get a second chance at it.
    let broken = match &o {
        Err(_) => true,
        Ok(x) => x.status.code() == Some(127) && !refused(&String::from_utf8_lossy(&x.stderr)),
    };
    if !root() && terminal && broken {
        eprintln!("The usual way to ask for permission doesn't work here, so sudo asks instead.");
        o = Command::new("sudo")
            .arg("--")
            .arg(HELPER)
            .args(args)
            .stderr(Stdio::inherit())
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|c| c.wait_with_output());
    }
    let o = o.map_err(|e| format!("Asking for permission didn't work: {e}"))?;
    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
    match o.status.code() {
        Some(0) => serde_json::from_slice(&o.stdout).map_err(|_| "Shield's helper gave an answer that can't be read".to_string()),
        Some(126) => Err("You didn't give permission, so nothing was changed.".into()),
        Some(127) if refused(&err) => Err("The password wasn't accepted, or this account isn't allowed to do that. Nothing was changed.".into()),
        Some(127) => Err("Permission couldn't be asked for, so nothing was changed. The command shown can be run in a terminal instead.".into()),
        _ => Err(err.lines().last().unwrap_or("It stopped without saying why").trim_start_matches("phosphor-shield-helper: ").to_string()),
    }
}

/// pkexec says 127 both when permission is refused and when it couldn't ask.
fn refused(err: &str) -> bool {
    err.contains("Not authorized")
}

fn done(v: serde_json::Value) -> Done {
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    Done { worked: v["worked"].as_bool().unwrap_or(false), output: s("output"), id: s("id") }
}

/// Whoever sits at another computer would close the door behind themselves.
pub fn not_over_ssh(job: &Job) -> Result<(), String> {
    if job.cuts_ssh() && std::env::var_os("SSH_CONNECTION").is_some() {
        return Err("You're connected to this PC over SSH, and this would cut you off. Do it at the PC itself. Nothing was changed.".into());
    }
    Ok(())
}

pub fn run(job: &Job, terminal: bool) -> Result<Done, String> {
    job.valid()?;
    not_over_ssh(job)?;
    if job.needs_root() {
        let mut args = vec![job.name().to_string()];
        args.extend(job.args());
        return helper(&args, terminal).map(done);
    }
    let (o, before) = perform(job, &Real)?;
    let id = History::open().add_record(|id| Record {
        id,
        time: now(),
        uid: unsafe { libc::geteuid() },
        job: job.clone(),
        command: job.commands().iter().map(|c| quoted(c)).collect::<Vec<_>>().join(" && "),
        worked: o.ok(),
        before,
        undoes: None,
    });
    Ok(Done { worked: o.ok(), output: o.both(), id })
}

pub fn undo(id: &str, terminal: bool) -> Result<Done, String> {
    let all = changes();
    let (r, can) = all.iter().find(|r| r.0.id.eq_ignore_ascii_case(id)).ok_or(format!("There's no change {id} in the history."))?;
    if !can {
        return Err(format!("{} can't be undone, or already was.", r.id));
    }
    if r.id.starts_with('S') {
        return helper(&["undo".into(), r.id.clone()], terminal).map(done);
    }
    let (mut worked, mut output, mut line) = (true, String::new(), String::new());
    for s in r.undo().unwrap_or_default() {
        let argv: Vec<&str> = s.iter().map(String::as_str).collect();
        let o = run_for(&argv, Duration::from_secs(60)).map_err(|e| format!("{} {e}", s[0]))?;
        worked &= o.ok();
        output.push_str(&o.both());
        line = quoted(&s);
    }
    let id = History::open().add_record(|id| Record {
        id,
        time: now(),
        uid: unsafe { libc::geteuid() },
        job: r.job.clone(),
        command: line,
        worked,
        before: vec![],
        undoes: Some(r.id.clone()),
    });
    Ok(Done { worked, output, id })
}

/// What only an administrator can read. Changes nothing.
pub fn deep(terminal: bool) -> Result<Deep, String> {
    let v = helper(&["read-deep".into()], terminal)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Did it help? Looks again at just that part. `None`: it's gone.
/// `Err`: can't be seen until later, and why.
pub fn look_again(f: &Finding, job: &Job, o: &Options) -> Result<Option<Finding>, String> {
    std::thread::sleep(Duration::from_millis(match job {
        Job::ServiceOff { .. } | Job::FirewallOn => 1500,
        _ => 300,
    }));
    match job {
        // The helper has already looked, as administrator.
        Job::CloseFirewall { .. } => return Ok(None),
        Job::FirewallOn => {
            let on = Real.text(&["systemctl", "is-active", "firewalld.service"]).is_some();
            return Ok((!on).then(|| f.clone()));
        }
        _ => {}
    }
    let (seen, now) = scan_one(&Real, o, &f.check).ok_or("That check doesn't exist")?;
    still(f, job, &seen.outcome, now)
}

/// Not being able to look isn't the same as gone.
fn still(f: &Finding, job: &Job, seen: &Outcome, now: Vec<Finding>) -> Result<Option<Finding>, String> {
    match (now.into_iter().find(|n| n.id == f.id), seen) {
        // The new version is there, but the old one runs until the next start.
        (Some(n), _) if matches!(job, Job::InstallSecurityUpdates) && n.fixes.is_empty() && !f.fixes.is_empty() => {
            Err("The updates are installed. Restart the PC to start using them.".into())
        }
        (Some(n), _) => Ok(Some(n)),
        (None, Outcome::Unknown(why)) => Err(format!("Shield couldn't look again, so it can't say whether that helped. {why}")),
        (None, _) => Ok(None),
    }
}

/// A finding of an earlier scan as it is now, before anything is done about it.
pub fn refresh(old: &Finding, scan: &Scan) -> Result<(Finding, Options), String> {
    let o = Options::default();
    // Seen as administrator: looking again would ask for a password just to read.
    // The helper makes sure the fix is still called for before it does anything.
    if scan.deep && old.id != "firewall-off" && CHECKS.iter().any(|c| c.id == old.check && c.deeper) {
        return Ok((old.clone(), o));
    }
    let (seen, now) = scan_one(&Real, &o, &old.check).ok_or("That check doesn't exist any more")?;
    match (now.into_iter().find(|f| f.id == old.id), seen.outcome) {
        (Some(f), _) => Ok((f, o)),
        (None, Outcome::Unknown(why)) => Err(format!("Shield can't look at \u{201c}{}\u{201d} right now. {why}", old.title)),
        (None, _) => Err(format!("\u{201c}{}\u{201d} is no longer there. Nothing to do.", old.title)),
    }
}

/// For the history: helped, didn't, or couldn't be seen.
pub fn helped(worked: bool, after: &Result<Option<Finding>, String>) -> Option<bool> {
    match after {
        _ if !worked => Some(false),
        Ok(left) => Some(left.is_none()),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_checks::Level;

    #[test]
    fn not_seeing_it_is_not_the_same_as_gone() {
        let f = Finding::new("x", Level::Problem, "t", "w").fix("a", "b", Job::InstallSecurityUpdates);
        let blind = Outcome::Unknown("no answer".into());
        let fine = Outcome::Fine(String::new());
        assert!(still(&f, &Job::FirewallOn, &blind, vec![]).is_err());
        assert_eq!(still(&f, &Job::FirewallOn, &fine, vec![]), Ok(None));
        assert_eq!(still(&f, &Job::FirewallOn, &fine, vec![f.clone()]), Ok(Some(f.clone())));
        // Installed, but the old kernel still runs: say restart, not "it didn't help".
        let waiting = Finding { fixes: vec![], ..f.clone() };
        assert!(still(&f, &Job::InstallSecurityUpdates, &fine, vec![waiting]).unwrap_err().contains("Restart"));
        assert_eq!((helped(true, &Err("x".into())), helped(false, &Ok(None)), helped(true, &Ok(None))), (None, Some(false), Some(true)));
    }

    #[test]
    fn a_refusal_is_not_a_breakdown() {
        assert!(super::refused("Error executing command as another user: Not authorized\n\nThis incident has been reported."));
        assert!(!super::refused("Error executing command as another user: No authentication agent found."));
        assert!(!super::refused("Error getting authority: Error initializing authority: Could not connect: No such file or directory"));
    }
}

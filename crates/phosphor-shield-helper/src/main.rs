// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! The part of Phosphor Shield that runs as root. It takes the name of one job and
//! what to do it to, checks both, does that one thing, and writes down what it did.
//! It never takes a command: the commands are built in shield-checks (D12).

use shield_checks::host::run_for;
use shield_checks::jobs::{perform, quoted, Job, Record};
use shield_checks::Real;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::process::ExitCode;
use std::time::Duration;

const STATE: &str = "/var/lib/phosphor-shield";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    if args.first().map(String::as_str) == Some("version") {
        println!("{}", shield_checks::VERSION);
        return ExitCode::SUCCESS;
    }
    match go(&args) {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("phosphor-shield-helper: {e}");
            ExitCode::FAILURE
        }
    }
}

fn go(args: &[String]) -> Result<serde_json::Value, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("this part needs administrator rights. Phosphor Shield starts it when you agree to a change".into());
    }
    // Who asked, for the notes. Then nothing of the caller's surroundings is kept.
    let uid = ["PKEXEC_UID", "SUDO_UID"].iter().find_map(|v| std::env::var(v).ok()?.parse().ok()).unwrap_or(0);
    let names: Vec<_> = std::env::vars_os().map(|v| v.0).collect();
    names.into_iter().for_each(|n| std::env::remove_var(n));
    std::env::set_var("PATH", shield_checks::host::PATH);
    std::env::set_var("LC_ALL", "C.UTF-8");
    std::env::set_var("HOME", "/root");
    std::env::set_current_dir("/").map_err(|e| e.to_string())?;
    unsafe {
        libc::umask(0o022);
        // Closing the window or pressing Ctrl+C must not cut a package change in half.
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    let name = args.first().ok_or("which job?")?;
    if name == "read-deep" {
        if args.len() > 1 {
            return Err("read-deep takes nothing after it".into());
        }
        return serde_json::to_value(shield_checks::deep::read(&Real)).map_err(|e| e.to_string());
    }
    let journal = Journal::open()?;
    if name == "undo" {
        let [_, id] = args else { return Err("undo needs one number from the history".into()) };
        return undo(&journal, id, uid);
    }
    let job = Job::parse(name, &args[1..])?;
    let (o, before) = perform(&job, &Real)?;
    let command = job.commands().iter().map(|c| quoted(c)).collect::<Vec<_>>().join(" && ");
    let id = journal.write(uid, job, command, o.ok(), before, None)?;
    Ok(
        serde_json::json!({ "id": id, "worked": o.ok(), "output": o.both().chars().rev().take(20_000).collect::<Vec<_>>().into_iter().rev().collect::<String>() }),
    )
}

fn undo(journal: &Journal, id: &str, uid: u32) -> Result<serde_json::Value, String> {
    let all = journal.read();
    let r = all.iter().find(|r| r.id == id).ok_or(format!("there is no change {id} in the history"))?;
    if all.iter().any(|x| x.worked && x.undoes.as_deref() == Some(id)) {
        return Err(format!("{id} has already been undone"));
    }
    let steps = r.undo().ok_or(format!("{id} can't be undone"))?;
    let (mut out, mut worked) = (String::new(), true);
    for s in &steps {
        let argv: Vec<&str> = s.iter().map(String::as_str).collect();
        match run_for(&argv, Duration::from_secs(600)) {
            Ok(o) => {
                worked &= o.ok();
                out.push_str(&o.both());
            }
            Err(e) => {
                worked = false;
                out.push_str(&format!("{} {e}\n", s[0]));
            }
        }
    }
    let command = steps.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(" && ");
    let new = journal.write(uid, r.job.clone(), command, worked, vec![], Some(id.into()))?;
    Ok(serde_json::json!({ "id": new, "worked": worked, "output": out }))
}

/// Root's own notes. Everyone may read them, only root writes them, and undo trusts nothing else.
struct Journal {
    _lock: File,
}

impl Journal {
    fn open() -> Result<Journal, String> {
        let _ = DirBuilder::new().mode(0o755).create(STATE);
        let lock =
            OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(format!("{STATE}/lock"));
        let lock = lock.map_err(|e| format!("{STATE} can't be written to: {e}"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("Shield is still busy with another change. Wait for it to finish".into());
        }
        Ok(Journal { _lock: lock })
    }

    fn read(&self) -> Vec<Record> {
        let t = std::fs::read_to_string(format!("{STATE}/journal.jsonl")).unwrap_or_default();
        t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }

    fn write(&self, uid: u32, job: Job, command: String, worked: bool, before: Vec<String>, undoes: Option<String>) -> Result<String, String> {
        let next = self.read().iter().filter_map(|r| r.id.strip_prefix('S')?.parse::<u64>().ok()).max().unwrap_or(0) + 1;
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let r = Record { id: format!("S{next}"), time, uid, job, command, worked, before, undoes };
        let line = serde_json::to_string(&r).map_err(|e| e.to_string())? + "\n";
        // The change is made by now; failing to note it is worth saying, not worth hiding the result.
        let f = OpenOptions::new().create(true).append(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(format!("{STATE}/journal.jsonl"));
        if let Err(e) = f.and_then(|mut f| f.write_all(line.as_bytes()).and_then(|_| f.sync_all())) {
            eprintln!("phosphor-shield-helper: the change was made, but couldn't be noted for undo: {e}");
            return Ok(String::new());
        }
        Ok(r.id)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_job_has_its_own_permission() {
        let p = include_str!("../../../data/io.github.the_cate_tech.PhosphorShield.policy");
        for j in shield_checks::jobs::ROOT_JOBS.iter().chain(&["undo", "read-deep"]) {
            assert!(p.contains(&format!("<action id=\"io.github.the_cate_tech.PhosphorShield.{j}\">")), "{j}");
            assert!(p.contains(&format!("exec.argv1\">{j}<")), "{j}");
        }
        assert_eq!(p.matches("<action id=").count(), shield_checks::jobs::ROOT_JOBS.len() + 2);
        assert!(!p.contains(">yes<"), "nothing runs as root without a password");
    }
}

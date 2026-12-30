// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! What only an administrator can read. The helper gathers it, the checks judge it.
//! Password hashes never leave the helper: only the names of accounts without one do.

use crate::host::{run_for, Host};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Deep {
    /// `sshd -T`: what the SSH server really uses, from all its files together.
    pub sshd: Option<String>,
    /// The firewall's zones in use, each as `firewall-cmd --list-all` shows it.
    pub zones: Vec<(String, String)>,
    /// Lines in sudoers that let someone become root without a password.
    pub free_sudo: Vec<String>,
    /// Accounts that can log in without a password.
    pub no_password: Vec<String>,
    /// Programs that always run as root and belong to no package.
    pub stray_root: Vec<String>,
    /// System files that every account may change.
    pub open_files: Vec<String>,
    /// Programs that differ from what their package brought.
    pub altered: Vec<String>,
    /// Running programs that started from a temporary folder, as `name: path`.
    pub from_temp: Vec<String>,
    /// What couldn't be looked at, and why.
    pub missed: Vec<String>,
}

/// Packages an intruder would change to stay in or to hide.
pub const CORE: [&str; 14] = [
    "openssh-server",
    "openssh-clients",
    "sudo",
    "pam",
    "pam-libs",
    "systemd",
    "coreutils",
    "util-linux",
    "util-linux-core",
    "bash",
    "shadow-utils",
    "glibc",
    "polkit",
    "procps-ng",
];

pub fn read(h: &dyn Host) -> Deep {
    let mut d = Deep { zones: zones(h), ..Default::default() };
    if h.exists("/usr/sbin/sshd") {
        match h.run(&["/usr/sbin/sshd", "-T"]) {
            Ok(o) if o.ok() => d.sshd = Some(o.out),
            Ok(o) => d.missed.push(format!("The SSH server's settings: {}", o.err.lines().next().unwrap_or("no answer"))),
            Err(e) => d.missed.push(format!("The SSH server's settings: sshd {e}")),
        }
    }
    match h.read("/etc/shadow") {
        Some(t) => d.no_password = empty(&t, &h.read("/etc/passwd").unwrap_or_default()),
        None => d.missed.push("The list of passwords".into()),
    }
    let mut files = vec!["/etc/sudoers".to_string()];
    files.extend(
        h.list("/etc/sudoers.d")
            .unwrap_or_default()
            .into_iter()
            .filter(|n| !n.contains('.') && !n.ends_with('~'))
            .map(|n| format!("/etc/sudoers.d/{n}")),
    );
    for f in files {
        d.free_sudo.extend(free(&h.read(&f).unwrap_or_default()).into_iter().map(|l| format!("{f}: {l}")));
    }
    d.from_temp = running(h);
    let mut argv = vec!["rpm", "-V", "--nodeps", "--noscripts"];
    argv.extend(CORE);
    match run_for(&argv, Duration::from_secs(120)) {
        Ok(o) => d.altered = changed(&o.out),
        Err(e) => d.missed.push(format!("Whether programs were altered: rpm {e}")),
    }
    let (root, open, whole) = walk(&["/usr", "/etc", "/opt", "/usr/local"]);
    d.open_files = open;
    if !whole {
        d.missed.push("Some folders: it took too long".into());
    }
    d.stray_root = root
        .into_iter()
        .filter(|p| run_for(&["rpm", "-qf", "--", p], Duration::from_secs(20)).is_ok_and(|o| !o.ok() && o.both().contains("not owned")))
        .collect();
    d
}

/// Reading the rules makes firewalld ask for a password, so an ordinary scan never does.
fn zones(h: &dyn Host) -> Vec<(String, String)> {
    let names = zone_names(h);
    names.into_iter().filter_map(|n| h.text(&["firewall-cmd", &format!("--zone={n}"), "--list-all"]).map(|t| (n, t))).collect()
}

/// The zones in use and the one for new connections. Every account may ask this.
pub fn zone_names(h: &dyn Host) -> Vec<String> {
    let active = h.text(&["firewall-cmd", "--get-active-zones"]).unwrap_or_default();
    let mut v: Vec<String> =
        active.lines().filter(|l| !l.starts_with(' ')).filter_map(|l| l.split(' ').next()).filter(|n| !n.is_empty()).map(String::from).collect();
    let main = h.text(&["firewall-cmd", "--get-default-zone"]).unwrap_or_default().trim().to_string();
    if !main.is_empty() && !v.contains(&main) {
        v.push(main);
    }
    v
}

/// Accounts with an empty password and a shell to log in to.
fn empty(shadow: &str, passwd: &str) -> Vec<String> {
    let shell = |n: &str| {
        let l = passwd.lines().find(|l| l.split(':').next() == Some(n)).unwrap_or("");
        !["nologin", "/false", "/sync", "/halt", "/shutdown"].iter().any(|s| l.ends_with(s))
    };
    let f = |l: &str| l.split(':').take(2).map(String::from).collect::<Vec<_>>();
    shadow.lines().map(f).filter(|v| v.len() == 2 && v[1].is_empty() && !v[0].is_empty() && shell(&v[0])).map(|v| v[0].clone()).collect()
}

fn free(sudoers: &str) -> Vec<String> {
    let joined = sudoers.replace("\\\n", " ");
    let bare = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
    joined
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && (l.contains("NOPASSWD:") || (l.starts_with("Defaults") && l.contains("!authenticate"))))
        .map(bare)
        .collect()
}

/// Programs started from a place that anyone may write to. AppImages run from /tmp/.mount_*.
pub fn running(h: &dyn Host) -> Vec<String> {
    let mut v = vec![];
    for pid in h.list("/proc").unwrap_or_default().iter().filter(|n| n.bytes().all(|b| b.is_ascii_digit())) {
        let Some(exe) = h.link(&format!("/proc/{pid}/exe")) else { continue };
        if let Some(exe) = Some(exe.clone()).filter(|e| in_temp(e)).or_else(|| script(h, pid, &exe)) {
            let name = h.read(&format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
            let l = format!("{name}: {exe}");
            if !v.contains(&l) {
                v.push(l);
            }
        }
    }
    v
}

/// The script an interpreter is running, when that lies in a temporary folder.
fn script(h: &dyn Host, pid: &str, exe: &str) -> Option<String> {
    let name = exe.rsplit('/').next()?;
    const RUNS: [&str; 9] = ["bash", "sh", "dash", "zsh", "python", "perl", "ruby", "node", "php"];
    if !RUNS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')) {
        return None;
    }
    let line = h.read(&format!("/proc/{pid}/cmdline"))?;
    line.split('\0').skip(1).find(|a| !a.starts_with('-')).filter(|a| in_temp(a)).map(String::from)
}

pub fn in_temp(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|t| path.starts_with(t)) && !path.starts_with("/tmp/.mount_")
}

/// Lines of `rpm -V` where a program's content changed. Settings may differ, and a missing
/// translation or manual is no sign of anything.
fn changed(out: &str) -> Vec<String> {
    const PROGRAMS: [&str; 6] = ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/usr/share/polkit-1/"];
    out.lines()
        .filter(|l| l.as_bytes().get(2) == Some(&b'5'))
        // One letter before the path: c is a settings file, d documentation, g made on this PC.
        .filter_map(|l| l.split_once(char::is_whitespace).map(|x| x.1.trim()).filter(|p| PROGRAMS.iter().any(|d| p.starts_with(d))))
        .map(String::from)
        .collect()
}

/// Set-uid programs, and files or folders open to all. Follows no links and stays on /usr's and /etc's drives.
fn walk(tops: &[&str]) -> (Vec<String>, Vec<String>, bool) {
    let end = Instant::now() + Duration::from_secs(60);
    let (mut root, mut open) = (vec![], vec![]);
    let mut todo: Vec<std::path::PathBuf> =
        tops.iter().map(Into::into).filter(|p: &std::path::PathBuf| p.symlink_metadata().is_ok_and(|m| m.is_dir())).collect();
    todo.retain(|p| p != Path::new("/usr/local") || !tops.contains(&"/usr"));
    while let Some(dir) = todo.pop() {
        if Instant::now() > end {
            return (root, open, false);
        }
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_symlink() {
                continue;
            }
            let p = e.path();
            let name = p.to_string_lossy().into_owned();
            if m.is_file() && m.uid() == 0 && m.mode() & 0o4000 != 0 && m.mode() & 0o111 != 0 {
                root.push(name.clone());
            }
            // A sticky folder is made for sharing.
            if (m.is_file() || m.is_dir()) && m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0 && open.len() < 200 {
                open.push(name);
            }
            if m.is_dir() {
                todo.push(p);
            }
        }
    }
    root.sort();
    open.sort();
    (root, open, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Fake;

    #[test]
    fn finds_accounts_without_a_password_and_no_more() {
        let p = "root:x:0:0::/root:/bin/bash\nmia::1000:1000::/home/mia:/bin/bash\nweb::48:48::/:/usr/sbin/nologin\n";
        assert_eq!(empty("root:!:1::\nmia::1::\nweb::1::\n", p), ["mia"]);
    }

    #[test]
    fn sudo_without_a_password() {
        let t = "# a NOPASSWD: ALL\n%wheel ALL=(ALL) ALL\nsam ALL=(ALL) \\\n  NOPASSWD: ALL\nDefaults:x !authenticate\n";
        assert_eq!(free(t), ["sam ALL=(ALL) NOPASSWD: ALL", "Defaults:x !authenticate"]);
    }

    #[test]
    fn altered_programs_but_not_settings() {
        let t = "S.5....T.  c /etc/ssh/sshd_config\nS.5....T.    /usr/bin/sudo\n.......T.    /usr/bin/su\nmissing     /usr/bin/ps\n.M...UG..  g /var/log/lastlog\nS.5....T.  d /usr/share/doc/x\n";
        assert_eq!(changed(t), ["/usr/bin/sudo"]);
    }

    #[test]
    fn programs_from_temporary_folders() {
        let h = Fake::new()
            .symlink("/proc/10/exe", "/tmp/.x/miner")
            .file("/proc/10/comm", "kworker\n")
            .symlink("/proc/11/exe", "/tmp/.mount_PhosphorAB/usr/bin/app")
            .symlink("/proc/12/exe", "/usr/bin/bash")
            .file("/proc/12/cmdline", "bash\0/dev/shm/x.sh\0")
            .symlink("/proc/13/exe", "/usr/bin/vim")
            .file("/proc/13/cmdline", "vim\0/tmp/letter\0")
            .symlink("/proc/14/exe", "/usr/bin/python3.12")
            .file("/proc/14/cmdline", "python3\0-u\0/home/sam/a.py\0/tmp/out\0");
        assert_eq!(running(&h), ["kworker: /tmp/.x/miner", ": /dev/shm/x.sh"]);
    }
}

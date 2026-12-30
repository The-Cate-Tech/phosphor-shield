// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Takes the names and numbers out of a report that identify you or your PC. The same
//! thing always gets the same stand-in, so a helper can still follow what happened.

use crate::host::Host;
use regex::{Captures, Regex};
use std::collections::HashMap;

pub struct Redactor {
    /// Words known to be private on this PC, longest first.
    words: Vec<(String, String)>,
    rules: Vec<(Regex, &'static str)>,
    home: Regex,
    seen: HashMap<String, String>,
    count: HashMap<&'static str, usize>,
}

/// Names that say nothing about anyone and would shred a report.
const COMMON: [&str; 26] = [
    "root",
    "user",
    "admin",
    "localhost",
    "linux",
    "rocky",
    "desktop",
    "laptop",
    "home",
    "pc",
    "server",
    "workstation",
    "guest",
    "test",
    "fedora",
    "redhat",
    "kernel",
    "system",
    "nas",
    "none",
    "default",
    "service",
    "network",
    "error",
    "failed",
    "dnf",
];

impl Redactor {
    pub fn new(h: &dyn Host) -> Redactor {
        let mut words: Vec<(String, String)> = vec![];
        let mut add = |w: &str, with: &str| {
            let w = w.trim();
            if w.chars().count() >= 3 && !COMMON.contains(&w.to_lowercase().as_str()) && !words.iter().any(|x| x.0.eq_ignore_ascii_case(w)) {
                words.push((w.to_string(), with.to_string()));
            }
        };
        for name in [h.read("/proc/sys/kernel/hostname"), h.read("/etc/hostname")].into_iter().flatten() {
            add(&name, "[computer]");
            add(name.split('.').next().unwrap_or(""), "[computer]");
        }
        let mut n = 0;
        for l in h.read("/etc/passwd").unwrap_or_default().lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 6 || !f[2].parse::<u32>().is_ok_and(|u| (1000..60000).contains(&u)) {
                continue;
            }
            n += 1;
            let who = if n == 1 { "[user]".to_string() } else { format!("[user {n}]") };
            let full = f[4].split(',').next().unwrap_or("");
            add(full, &who);
            full.split_whitespace().for_each(|p| add(p, &who));
            add(f[0], &who);
            add(f[5].rsplit('/').next().unwrap_or(""), &who);
        }
        for (v, w) in [("USER", "[user]"), ("SUDO_USER", "[user]")] {
            add(&h.var(v).unwrap_or_default(), w);
        }
        for l in h.text(&["lsblk", "-dno", "SERIAL,WWN"]).unwrap_or_default().split_whitespace() {
            add(l, "[serial number]");
        }
        for f in ["product_serial", "board_serial", "chassis_serial", "product_uuid"] {
            add(&h.read(&format!("/sys/class/dmi/id/{f}")).unwrap_or_default(), "[serial number]");
        }
        add(&h.read("/etc/machine-id").unwrap_or_default(), "[machine id]");
        // Wi-Fi names say where you live.
        for l in h.text(&["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"]).unwrap_or_default().lines() {
            if let Some((name, kind)) = l.rsplit_once(':') {
                if kind.contains("wireless") || kind.contains("vpn") || kind.contains("wireguard") {
                    add(&name.replace("\\:", ":"), "[network name]");
                }
            }
        }
        words.sort_by_key(|w| std::cmp::Reverse(w.0.len()));
        let r = |s: &str| Regex::new(s).unwrap();
        let rules = vec![
            (r(r"(?i)\b(password|passwd|passphrase|token|secret|api[_-]?key|psk)(\s*[=:]\s*)\S+"), "secret"),
            (r(r"(?i)(--(?:password|passwd|passphrase|token|secret|api-?key)|\bbearer)(\s+)\S+"), "secret"),
            (r(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@"), "login"),
            (r(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}\b"), "email"),
            (r(r"(?i)\b[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\b"), "tailnet name"),
            (r(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "id"),
            (r(r"(?i)\b(?:[0-9a-f]{2}[:-]){5,}[0-9a-f]{2}\b"), "MAC"),
            // USB network adapters are named after their address.
            (r(r"\b(?:en|wl|ww)x[0-9a-f]{12}\b"), "network card"),
            (
                r(
                    r"(?i)(?:\b[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|(?:\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6}\b)?",
                ),
                "IPv6",
            ),
            (r(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "IP"),
            (r(r"(?i)\b[0-9a-f]{32}\b"), "id"),
            (r(r"\b(?:SHA256:)[A-Za-z0-9+/=]{20,}"), "key"),
        ];
        let home = r(r"((?:^|[^\w.-])(?:/var)?(?:/home|/run/media)/)[^/\s\[\]:,;'\x22)]+");
        Redactor { words, rules, home, seen: HashMap::new(), count: HashMap::new() }
    }

    pub fn clean(&mut self, text: &str) -> String {
        let mut t = text.to_string();
        let (seen, count) = (&mut self.seen, &mut self.count);
        for (re, kind) in &self.rules {
            t = re
                .replace_all(&t, |c: &Captures| {
                    let all = &c[0];
                    match *kind {
                        "secret" => return format!("{}{}[removed]", &c[1], &c[2]),
                        "login" => return format!("{}[login]@", &c[1]),
                        // These are the same on every PC, and often the point.
                        "IP" if all.starts_with("127.") || all.starts_with("0.") || all.starts_with("255.") => return all.to_string(),
                        "IPv6" if all.len() < 6 || !all.contains(|x: char| x.is_ascii_hexdigit()) || is_code_path(&t, c) => return all.to_string(),
                        _ => {}
                    }
                    let key = all.to_lowercase();
                    seen.entry(key)
                        .or_insert_with(|| {
                            let n = count.entry(kind).or_insert(0);
                            *n += 1;
                            format!("[{kind} {n}]")
                        })
                        .clone()
                })
                .into_owned();
        }
        for (w, with) in &self.words {
            t = whole_word(&t, w, with);
        }
        // Account names that are too short or too common to look for everywhere.
        self.home.replace_all(&t, "$1[user]").into_owned()
    }
}

/// `std::dead::beef` in a crash log isn't an address.
fn is_code_path(t: &str, c: &Captures) -> bool {
    let m = c.get(0).unwrap();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let (before, after) = (&t[..m.start()], &t[m.end()..]);
    word(before.chars().next_back()) || word(after.chars().next()) || before.ends_with("::") || after.starts_with("::")
}

/// Case doesn't matter, but `dan` isn't replaced inside `dangerous`.
fn whole_word(t: &str, w: &str, with: &str) -> String {
    let re = Regex::new(&format!("(?i){}", regex::escape(w))).unwrap();
    let mut out = String::with_capacity(t.len());
    let mut last = 0;
    for m in re.find_iter(t) {
        let letter = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        if letter(t[..m.start()].chars().next_back()) || letter(t[m.end()..].chars().next()) {
            continue;
        }
        out.push_str(&t[last..m.start()]);
        out.push_str(with);
        last = m.end();
    }
    out.push_str(&t[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Fake;

    fn pc() -> Redactor {
        Redactor::new(
            &Fake::new()
                .file("/etc/hostname", "bluebird.lan\n")
                .file(
                    "/etc/passwd",
                    "root:x:0:0:root:/root:/bin/bash\ndan:x:1000:1000:Dan Example:/home/dan:/bin/bash\nmia:x:1001:1001::/home/mia:/bin/bash\n",
                )
                .file("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
                .cmd("lsblk -dno SERIAL,WWN", 0, "S5H9NS0N123456 0x5002538e40a1b2c3\n")
                .cmd("nmcli -t -f NAME,TYPE connection show", 0, "Maple Street 12:802-11-wireless\nWired connection 1:802-3-ethernet\n"),
        )
    }

    #[test]
    fn nothing_private_is_left() {
        let mut r = pc();
        let t = r.clean(
            "bluebird sshd: dan from 192.168.1.23 port 22, Dan Example <dan@example.com> /home/dan/x /home/mia\n\
             link 3c:7c:3f:1e:22:9a up, 192.168.1.23 and 10.0.0.7, fe80::3e7c:3fff:fe1e:229a, 2001:db8:1:2:3:4:5:6\n\
             disk S5H9NS0N123456 on UUID=726bc781-b6f1-49ed-b938-17929071430d, machine 0123456789abcdef0123456789abcdef\n\
             joined Maple Street 12, password=hunter2 https://me:pw@host.org/x petra.tail1234.ts.net ping fd7a:115c::1: timed out",
        );
        for bad in [
            "bluebird",
            "dan",
            "Example",
            "mia",
            "192.168",
            "10.0.0.7",
            "3c:7c",
            "fe80",
            "2001:db8",
            "fd7a",
            "S5H9",
            "726bc781",
            "0123456789abcdef",
            "Maple",
            "hunter2",
            "me:pw",
            "tail1234",
        ] {
            assert!(!t.to_lowercase().contains(&bad.to_lowercase()), "{bad} is still in:\n{t}");
        }
        assert_eq!(t.matches("[IP 1]").count(), 2, "the same address keeps its stand-in:\n{t}");
    }

    #[test]
    fn short_names_and_hidden_addresses() {
        let mut r = Redactor::new(&Fake::new().file("/etc/passwd", "ed:x:1000:1000::/home/ed:/bin/bash\n"));
        assert_eq!(r.clean("/home/ed/.config on /run/media/ed/Films"), "/home/[user]/.config on /run/media/[user]/Films");
        assert_eq!(r.clean("enx3c7c3f1e229a (ethernet)"), "[network card 1] (ethernet)");
        assert_eq!(
            r.clean("curl -H 'Authorization: Bearer abc.def' --password hunter2 -v"),
            "curl -H 'Authorization: Bearer [removed] --password [removed] -v"
        );
        assert_eq!(r.clean("/usr/share/home/x /home is full"), "/usr/share/home/x /home is full");
    }

    #[test]
    fn what_helps_stays() {
        let mut r = pc();
        for keep in [
            "kernel 6.12.0-264.16.1.el10_3.x86_64 on Rocky Linux 10.3",
            "dangerous abundance",
            "at 12:34:56 listening on 127.0.0.1:631 and 0.0.0.0",
            "core::option::unwrap_failed std::fs::read ab::cd::ef_g",
            "GStreamer::init NVRM: Xid (PCI:0000:0a:00): 79",
            "httpd_t:s0 system_u:object_r:user_home_t:s0:c0.c1023",
            "Wired connection 1",
        ] {
            assert_eq!(r.clean(keep), keep);
        }
    }
}

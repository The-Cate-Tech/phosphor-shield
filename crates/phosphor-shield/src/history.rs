// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! What was found, when it went away, and which fix was tried, so that a problem
//! that comes back is recognized. Kept on this PC, readable only by you.

use crate::settings::{data_dir, write};
use crate::text::{now, when};
use serde::{Deserialize, Serialize};
use shield_checks::jobs::Record;
use shield_checks::{Outcome, Scan, CHECKS};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub time: u64,
    /// `found`, `gone`, or `fix`.
    pub kind: String,
    pub check: String,
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worked: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Last {
    pub time: u64,
    pub scan: Scan,
}

pub struct History {
    dir: PathBuf,
    pub events: Vec<Event>,
}

const KEEP: usize = 3000;

impl History {
    pub fn open() -> History {
        History::at(data_dir())
    }
    pub fn at(dir: PathBuf) -> History {
        let t = std::fs::read_to_string(dir.join("history.jsonl")).unwrap_or_default();
        History { dir, events: t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect() }
    }

    fn save(&mut self) {
        let _ = std::fs::create_dir_all(&self.dir);
        if self.events.len() > KEEP {
            self.events.drain(..self.events.len() - KEEP);
        }
        let t: String = self.events.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|l| l + "\n").collect();
        let _ = write(&self.dir.join("history.jsonl"), &t);
    }

    /// Compare a full scan with what was open before.
    pub fn note(&mut self, scan: &Scan) {
        let time = now();
        let before = self.events.len();
        let open: Vec<Event> = self.open_now().into_iter().cloned().collect();
        for f in &scan.findings {
            if !open.iter().any(|e| e.id == f.id) {
                self.events.push(Event {
                    time,
                    kind: "found".into(),
                    check: f.check.clone(),
                    id: f.id.clone(),
                    title: f.title.clone(),
                    fix: None,
                    worked: None,
                });
            }
        }
        for e in open {
            // A check that couldn't look this time says nothing about what it saw last time.
            let looked = scan.checks.iter().any(|c| c.id == e.check && !matches!(c.outcome, Outcome::Unknown(_)));
            // Nor does a scan without the administrator's view about what only that view shows.
            let looked = looked && (scan.deep || !CHECKS.iter().any(|c| c.id == e.check && c.deeper));
            if looked && !scan.findings.iter().any(|f| f.id == e.id) {
                self.events.push(Event { time, kind: "gone".into(), ..e });
            }
        }
        if self.events.len() != before {
            self.save();
        }
        let _ = std::fs::create_dir_all(&self.dir);
        let _ = write(&self.dir.join("last.json"), &serde_json::to_string(&Last { time, scan: scan.clone() }).unwrap_or_default());
    }

    pub fn tried(&mut self, check: &str, id: &str, title: &str, fix: &str, worked: Option<bool>) {
        self.events.push(Event {
            time: now(),
            kind: "fix".into(),
            check: check.into(),
            id: id.into(),
            title: title.into(),
            fix: Some(fix.into()),
            worked,
        });
        self.save();
    }

    fn open_now(&self) -> Vec<&Event> {
        let mut open: Vec<&Event> = vec![];
        for e in self.events.iter().filter(|e| e.kind != "fix") {
            open.retain(|o| o.id != e.id);
            if e.kind == "found" {
                open.push(e);
            }
        }
        open
    }

    pub fn last(&self) -> Option<Last> {
        serde_json::from_str(&std::fs::read_to_string(self.dir.join("last.json")).ok()?).ok()
    }

    /// What we know about this one from before, in a sentence. `None` if it's new.
    pub fn recall(&self, id: &str) -> Option<String> {
        let mine: Vec<&Event> = self.events.iter().filter(|e| e.id == id).collect();
        let found: Vec<&&Event> = mine.iter().filter(|e| e.kind == "found").collect();
        let mut s = match found.len() {
            0 => return None,
            1 => String::new(),
            n => format!(
                "This has come back: it was here {} before, last on {}.",
                if n == 2 { "once".into() } else { format!("{} times", n - 1) },
                when(found[n - 2].time)
            ),
        };
        if let Some(r) = mine.iter().rev().find(|e| e.kind == "fix") {
            let what = r.fix.as_deref().unwrap_or("a fix");
            let how = match r.worked {
                Some(true) => "It helped then.",
                Some(false) => "It didn't solve it.",
                None => "Whether it helped couldn't be seen right away.",
            };
            s = format!("{s} You tried \u{201c}{what}\u{201d} on {}. {how}", when(r.time)).trim().to_string();
        }
        Some(s).filter(|s| !s.is_empty())
    }

    /// Changes made as you.
    pub fn my_records(&self) -> Vec<Record> {
        records(&self.dir.join("journal.jsonl"))
    }
    pub fn add_record(&self, make: impl FnOnce(String) -> Record) -> String {
        let all = self.my_records();
        let n = all.iter().filter_map(|r| r.id.strip_prefix('U')?.parse::<u64>().ok()).max().unwrap_or(0) + 1;
        let r = make(format!("U{n}"));
        let t: String = all.iter().chain([&r]).filter_map(|e| serde_json::to_string(e).ok()).map(|l| l + "\n").collect();
        let _ = std::fs::create_dir_all(&self.dir);
        let _ = write(&self.dir.join("journal.jsonl"), &t);
        r.id
    }
}

fn records(p: &std::path::Path) -> Vec<Record> {
    std::fs::read_to_string(p).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Everything Shield changed on this PC, newest first, and whether it can still be taken back.
pub fn changes() -> Vec<(Record, bool)> {
    let mut all = records(std::path::Path::new("/var/lib/phosphor-shield/journal.jsonl"));
    all.extend(History::open().my_records());
    all.sort_by_key(|r| std::cmp::Reverse(r.time));
    let undone: Vec<String> = all.iter().filter(|r| r.worked).filter_map(|r| r.undoes.clone()).collect();
    all.into_iter()
        .map(|r| {
            let can = r.undo().is_some() && !undone.contains(&r.id);
            (r, can)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_checks::{Checked, Finding, Level};

    fn scan(found: bool, outcome: Outcome) -> Scan {
        let mut f = Finding::new("service-x", Level::Problem, "X", "x");
        f.check = "services".into();
        Scan {
            findings: if found { vec![f] } else { vec![] },
            checks: vec![Checked { id: "services".into(), title: String::new(), outcome }],
            ..Default::default()
        }
    }

    #[test]
    fn a_problem_that_comes_back_is_recognized() {
        let dir = std::env::temp_dir().join(format!("shield-history-{}", std::process::id()));
        let mut h = History::at(dir.clone());
        h.note(&scan(true, Outcome::Found(1)));
        h.note(&scan(true, Outcome::Found(1)));
        assert_eq!(h.events.len(), 1, "the same problem is noted once");
        assert_eq!(h.recall("service-x"), None);
        h.note(&scan(false, Outcome::Unknown("no".into())));
        assert_eq!(h.events.len(), 1, "not looking isn't the same as gone");
        h.tried("services", "service-x", "X", "Start it again", Some(true));
        h.note(&scan(false, Outcome::Fine("ok".into())));
        h.note(&scan(true, Outcome::Found(1)));
        let h = History::at(dir.clone());
        let r = h.recall("service-x").unwrap();
        assert!(r.contains("come back") && r.contains("Start it again") && r.contains("helped"), "{r}");
        assert_eq!(h.last().unwrap().scan.findings.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

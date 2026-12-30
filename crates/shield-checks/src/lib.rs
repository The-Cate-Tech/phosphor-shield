// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! shield-checks: what Phosphor Shield knows about the security of a Rocky/RHEL PC.
//! Every check only reads. Facts come from the system's own tools and files; a check
//! that couldn't look says so instead of saying "fine". The bugs that need more than an
//! ordinary update are data, in data/watchlist.json, so a new one needs no new code.

pub mod checks;
pub mod deep;
pub mod host;
pub mod jobs;
pub mod redact;
pub mod version;
pub mod watchlist;

use serde::{Deserialize, Serialize};

pub use checks::{scan, scan_one, CHECKS};
pub use host::{Host, Real};
pub use jobs::Job;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Worst first, so sorting puts what matters on top.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Someone could take over this PC with it.
    Serious,
    /// A protection is missing or a door is open.
    Problem,
    /// A choice worth knowing about.
    Note,
}

/// One thing a person can agree to: a single job, and what it will change.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fix {
    pub title: String,
    pub changes: String,
    pub job: Job,
}

/// How much can go wrong with a command that a person runs themselves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Only looks, or is easy to take back.
    #[default]
    Safe,
    /// Changes something that you may miss. Says how to take it back.
    Careful,
    /// Can lock you out, stop the PC from starting, or lose data. The command stays hidden
    /// behind a warning, and Shield never runs it (D14).
    Extreme,
}

/// A step Shield explains but doesn't run, with its command.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ByHand {
    pub why: String,
    pub command: String,
    #[serde(default)]
    pub risk: Risk,
    /// What can go wrong. Never empty for an extreme step.
    #[serde(default)]
    pub danger: String,
    /// How to take it back.
    #[serde(default)]
    pub undo: String,
    /// Where to read about it first: the makers' own pages.
    #[serde(default)]
    pub read: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable between scans, and typed by people: `service-cups`.
    pub id: String,
    pub check: String,
    pub level: Level,
    pub title: String,
    /// What it is, for someone who has never opened a terminal.
    pub what: String,
    /// The lines this rests on, as the system wrote them.
    pub evidence: Vec<String>,
    #[serde(default)]
    pub fixes: Vec<Fix>,
    #[serde(default)]
    pub by_hand: Vec<ByHand>,
}

impl Finding {
    pub fn new(id: impl Into<String>, level: Level, title: impl Into<String>, what: impl Into<String>) -> Finding {
        Finding {
            id: slug(&id.into()),
            check: String::new(),
            level,
            title: title.into(),
            what: what.into(),
            evidence: vec![],
            fixes: vec![],
            by_hand: vec![],
        }
    }
    pub fn saw(mut self, line: impl Into<String>) -> Finding {
        let line: String = line.into();
        let line = line.trim_end();
        if !line.is_empty() {
            self.evidence.push(line.chars().take(600).collect());
        }
        self
    }
    pub fn saw_all<S: Into<String>>(self, lines: impl IntoIterator<Item = S>) -> Finding {
        lines.into_iter().fold(self, |f, l| f.saw(l))
    }
    pub fn fix(mut self, title: impl Into<String>, changes: impl Into<String>, job: Job) -> Finding {
        self.fixes.push(Fix { title: title.into(), changes: changes.into(), job });
        self
    }
    pub fn hand(mut self, why: impl Into<String>, command: impl Into<String>) -> Finding {
        self.by_hand.push(ByHand { why: why.into(), command: command.into(), ..Default::default() });
        self
    }
    pub fn careful(mut self, why: &str, command: &str, undo: &str) -> Finding {
        self.by_hand.push(ByHand { why: why.into(), command: command.into(), risk: Risk::Careful, undo: undo.into(), ..Default::default() });
        self
    }
    pub fn extreme(mut self, why: &str, command: &str, danger: &str, undo: &str, read: &[&str]) -> Finding {
        self.by_hand.push(ByHand {
            why: why.into(),
            command: command.into(),
            risk: Risk::Extreme,
            danger: danger.into(),
            undo: undo.into(),
            read: read.iter().map(|r| r.to_string()).collect(),
        });
        self
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", content = "detail", rename_all = "lowercase")]
pub enum Outcome {
    /// Looked, and it's fine. The text says what was fine.
    Fine(String),
    Found(usize),
    /// Could not look, and why. Never shown as fine.
    Unknown(String),
    /// This PC doesn't have the thing.
    Absent(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Checked {
    pub id: String,
    pub title: String,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub checks: Vec<Checked>,
    /// What only an administrator can read was part of it.
    #[serde(default)]
    pub deep: bool,
}

/// What a scan may use beyond what this user can read.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Read as administrator by the helper.
    pub deep: Option<deep::Deep>,
}

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn size(bytes: u64) -> String {
    let gb = bytes as f64 / 1e9;
    if gb >= 10.0 {
        format!("{gb:.0} GB")
    } else {
        format!("{gb:.1} GB")
    }
}

/// `1 update`, `3 updates`.
pub fn many(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

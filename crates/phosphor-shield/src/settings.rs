// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
use serde::{Deserialize, Serialize};
use shield_checks::{Finding, Level, Outcome, Scan};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub look: String,
    /// Phosphor Link: let Phosphor and local AI models read findings.
    pub bus: bool,
    /// Findings the person looked at and said are fine as they are.
    pub kept: Vec<String>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { look: "modern".into(), bus: false, kept: vec![] }
    }
}

fn base(var: &str, home: &str) -> PathBuf {
    let set = std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute());
    set.unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/root".into())).join(home)).join("phosphor-shield")
}
pub fn data_dir() -> PathBuf {
    base("XDG_DATA_HOME", ".local/share")
}
fn file() -> PathBuf {
    base("XDG_CONFIG_HOME", ".config").join("settings.json")
}

impl Settings {
    pub fn load() -> Settings {
        std::fs::read_to_string(file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    pub fn save(&self) {
        let f = file();
        let _ = std::fs::create_dir_all(f.parent().unwrap());
        let _ = write(&f, &serde_json::to_string_pretty(self).unwrap_or_default());
    }
}

/// Take out what the person said is fine, and say so where it was. Serious findings always stay (D16).
pub fn set_aside(s: &mut Scan, kept: &[String]) -> usize {
    let before = s.findings.len();
    let aside: Vec<Finding> = s.findings.iter().filter(|f| f.level != Level::Serious && kept.contains(&f.id)).cloned().collect();
    s.findings.retain(|f| f.level == Level::Serious || !kept.contains(&f.id));
    for c in s.checks.iter_mut() {
        let n = aside.iter().filter(|f| f.check == c.id).count();
        let left = s.findings.iter().filter(|f| f.check == c.id).count();
        if n > 0 {
            c.outcome = if left > 0 {
                Outcome::Found(left)
            } else {
                Outcome::Fine(format!("Nothing new. You said {n} {} fine", if n == 1 { "thing here is" } else { "things here are" }))
            };
        }
    }
    before - s.findings.len()
}

/// Whole or not at all, and only for you.
pub fn write(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut t = path.as_os_str().to_owned();
    t.push(format!(".{}.new", std::process::id()));
    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&t)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&t, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_checks::Checked;

    #[test]
    fn what_is_fine_goes_away_but_never_what_is_serious() {
        let f = |id: &str, l: Level| Finding { check: "services".into(), ..Finding::new(id, l, "t", "w.") };
        let mut s = Scan {
            findings: vec![f("a", Level::Serious), f("b", Level::Note)],
            checks: vec![Checked { id: "services".into(), title: String::new(), outcome: Outcome::Found(2) }],
            ..Default::default()
        };
        assert_eq!(set_aside(&mut s, &["a".into(), "b".into()]), 1);
        assert_eq!((s.findings.len(), &s.checks[0].outcome), (1, &Outcome::Found(1)));
    }
}

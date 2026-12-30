// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Keys and passwords that programs keep in your home folder. Shield looks at who may read
//! them and at how a key begins, and never shows what's inside.

use super::{Answer, Ctx, Skip};
use crate::{Finding, Host, Job, Level};

const FILES: [(&str, &str); 9] = [
    (".netrc", "passwords for websites and servers"),
    (".git-credentials", "your Git passwords"),
    (".pgpass", "database passwords"),
    (".aws/credentials", "keys to Amazon's cloud"),
    (".kube/config", "keys to a Kubernetes cluster"),
    (".docker/config.json", "logins for container sites"),
    (".config/gh/hosts.yml", "your GitHub login"),
    (".config/rclone/rclone.conf", "logins for cloud storage"),
    (".gnupg", "your encryption keys"),
];

/// How an OpenSSH key without a passphrase begins: the cipher is "none".
const BARE: &str = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU";

/// Private keys in ~/.ssh, with whether each is without a passphrase.
fn keys(h: &dyn Host, dir: &str) -> Vec<(String, bool)> {
    let names = h.list(dir).unwrap_or_default();
    names
        .into_iter()
        .filter(|n| !n.ends_with(".pub") && !n.starts_with("known_hosts") && !matches!(n.as_str(), "config" | "authorized_keys"))
        .filter_map(|n| {
            let p = format!("{dir}/{n}");
            // A socket or a huge file isn't a key.
            h.stat(&p).filter(|s| s.0 > 0 && s.0 < 100_000)?;
            let t = h.read(&p)?;
            let first = t.lines().next()?;
            if !(first.starts_with("-----BEGIN") && first.contains("PRIVATE KEY")) {
                return None;
            }
            let bare = if first.contains("OPENSSH") { t.lines().nth(1).is_some_and(|l| l.starts_with(BARE)) } else { !t.contains("ENCRYPTED") };
            Some((p, bare))
        })
        .collect()
}

pub fn run(c: &Ctx) -> Answer {
    let h = c.h;
    if h.uid() == 0 {
        return Err(Skip::Unknown("This looks at your own files. Run Shield as yourself for it".into()));
    }
    let home = h.var("HOME").filter(|p| h.mode(p).is_some()).ok_or(Skip::Unknown("Your home folder can't be read".into()))?;
    let ssh = format!("{home}/.ssh");
    let keys = keys(h, &ssh);
    let mut watch: Vec<(String, &str)> = FILES.iter().map(|f| (format!("{home}/{}", f.0), f.1)).collect();
    watch.push((ssh, "your SSH keys"));
    watch.extend(keys.iter().map(|k| (k.0.clone(), "a key that logs you in elsewhere")));
    let short = |p: &str| p.strip_prefix(&home).map_or(p.to_string(), |r| format!("~{r}"));
    // Behind a home folder that only you can enter, a loose file inside is out of reach.
    let closed = h.mode(&home).is_some_and(|m| m & 0o077 == 0);
    let mut found = vec![];
    for (p, about) in &watch {
        let Some(m) = h.mode(p).filter(|m| m & 0o170000 != 0o120000) else { continue };
        // Listing ~/.ssh gives little away; writing into it gives everything.
        let loose = if p.ends_with("/.ssh") { m & 0o022 } else { m & 0o077 };
        if loose != 0 {
            found.push(
                Finding::new(
                    format!("readable-{}", short(p)),
                    if closed { Level::Note } else { Level::Problem },
                    format!("Other accounts may open {}", short(p)),
                    format!(
                        "It holds {about}. {}",
                        if closed {
                            "Your home folder keeps others out for now, but the file itself should too."
                        } else {
                            "Any other account on this PC, and any service that's broken into, can read it."
                        }
                    ),
                )
                .saw(format!("{} has mode {:o}", short(p), m & 0o7777))
                .fix(
                    "Make it private",
                    "Only you can open it from now on. The programs that use it are happier too: SSH refuses keys that others can read.",
                    Job::MakePrivate { path: p.clone() },
                ),
            );
        }
    }
    let bare: Vec<String> = keys.iter().filter(|k| k.1).map(|k| short(&k.0)).collect();
    if !bare.is_empty() {
        let first = keys.iter().find(|k| k.1).unwrap().0.clone();
        found.push(
            Finding::new("keys-without-passphrase", Level::Note, "Some of your SSH keys have no passphrase", "Whoever copies such a file can log in wherever the key is accepted. With a passphrase, the file alone is worthless. Keys that a program uses by itself, for a backup for example, can't have one.")
                .saw_all(bare)
                .hand("Give a key a passphrase. GNOME remembers it, so you type it once after logging in. The key stays the same key:", format!("ssh-keygen -p -f {}", crate::jobs::quoted(&[first]))),
        );
    }
    if h.stat(&format!("{home}/.git-credentials")).is_some_and(|s| s.0 > 0) {
        found.push(
            Finding::new(
                "git-passwords",
                Level::Note,
                "Git keeps your passwords in a plain file",
                "Every program you run can read ~/.git-credentials. GitHub's own tool keeps the login in the desktop's locked keyring instead.",
            )
            .saw("~/.git-credentials")
            .hand("Log in with GitHub's tool (package gh), which asks to look after Git's logins too:", "gh auth login"),
        );
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;

    fn pc(home: u32) -> Fake {
        Fake::new().env("HOME", "/home/sam").perm("/home/sam", 0o040000 | home)
    }
    fn key(cipher: &str) -> String {
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{cipher}AAAAEbm9uZQAAAAAAAAABAAAA\n-----END")
    }

    #[test]
    fn keys_others_can_read() {
        let h = pc(0o755)
            .file("/home/sam/.ssh/id_ed25519", &key(BARE))
            .perm("/home/sam/.ssh/id_ed25519", 0o100644)
            .file("/home/sam/.ssh/id_ed25519.pub", "ssh-ed25519 x")
            .file("/home/sam/.ssh/config", "Host x");
        let f = go(run, &h);
        assert_eq!(f.iter().map(|f| f.level).collect::<Vec<_>>(), [Level::Problem, Level::Note]);
        assert!(!serde_json::to_string(&f).unwrap().contains("b3Blbn"), "what's inside a key is never shown");
        assert_eq!(go(run, &pc(0o700).file("/home/sam/.netrc", "x"))[0].level, Level::Note);
    }

    #[test]
    fn nothing_to_say() {
        assert!(go(run, &pc(0o700)).is_empty());
        let good = pc(0o755).file("/home/sam/.ssh/id", &key("b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI")).perm("/home/sam/.ssh/id", 0o100600);
        assert!(go(run, &good).is_empty());
        assert!(matches!(skipped(run, &Fake::new()), Skip::Unknown(_)));
    }
}

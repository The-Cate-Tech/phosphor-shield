// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Background services that not everybody needs, and how the SSH server is set up.

use super::{Answer, Ctx, Skip};
use crate::jobs::{units, SERVICES};
use crate::{Finding, Job, Level};

pub fn run(c: &Ctx) -> Answer {
    let all: Vec<&str> = SERVICES.iter().flat_map(|s| s.units).copied().collect();
    if c.h.text(&["systemctl", "show", "--no-pager", "-p", "Id", "--", "systemd-journald.service"]).is_none() {
        return Err(Skip::Unknown("systemctl didn't answer, so Shield can't see which services are on".into()));
    }
    let state = units(c.h, &all);
    let mut found = vec![];
    for s in SERVICES.iter() {
        let mine: Vec<_> = state.iter().filter(|u| s.units.contains(&u.id.as_str())).collect();
        // Printing has its own entry; the search for shared printers is a different question.
        let on: Vec<_> = mine.iter().filter(|u| (u.active || u.boot) && (s.key == "printer-search" || u.id != "cups-browsed.service")).collect();
        if on.is_empty() {
            continue;
        }
        let level = if matches!(s.key, "telnet" | "ftp" | "rpcbind") { Level::Problem } else { Level::Note };
        found.push(
            Finding::new(
                format!("service-{}", s.key),
                level,
                format!("Do you use this? {}", s.name),
                format!("{} If you don't use it, switch it off: what isn't running can't be broken into.", s.about),
            )
            .saw_all(on.iter().map(|u| {
                format!(
                    "{}: {}, {}",
                    u.id,
                    if u.active { "running now" } else { "not running now" },
                    if u.boot { "starts with the PC" } else { "doesn't start with the PC" }
                )
            }))
            .fix(
                "Switch it off",
                s.without,
                Job::ServiceOff { service: s.key.into(), units: mine.iter().map(|u| u.id.clone()).collect() },
            ),
        );
    }
    Ok(found)
}

const SSH_DOCS: &str = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/securing_networks/using-secure-communications-between-two-systems-with-openssh";

pub fn ssh(c: &Ctx) -> Answer {
    let u = units(c.h, &["sshd.service", "sshd.socket"]);
    if !u.iter().any(|u| u.active || u.boot) {
        if c.h.text(&["systemctl", "show", "--no-pager", "-p", "Id", "--", "systemd-journald.service"]).is_none() {
            return Err(Skip::Unknown("systemctl didn't answer".into()));
        }
        return Err(Skip::Absent("Off, so nobody can log in from another computer".into()));
    }
    let Some(deep) = &c.o.deep else {
        return Err(Skip::Unknown("It's on. Its settings can only be read by an administrator. Look deeper to check them.".into()));
    };
    let Some(t) = &deep.sshd else { return Err(Skip::Unknown("The SSH server didn't tell its settings".into())) };
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k).filter(|r| r.starts_with(' '))).unwrap_or("").trim().to_lowercase();
    let mut found = vec![];
    if get("permitemptypasswords") == "yes" {
        found.push(
            Finding::new(
                "ssh-empty-passwords",
                Level::Serious,
                "Remote login accepts accounts without a password",
                "Anyone who can reach this PC can log in to such an account.",
            )
            .saw("permitemptypasswords yes")
            .careful(
                "Say no in a small settings file of its own, then let the server read it again:",
                "echo 'PermitEmptyPasswords no' | sudo tee /etc/ssh/sshd_config.d/01-shield-empty.conf && sudo sshd -t && sudo systemctl reload sshd",
                "Empty that file again, then: sudo systemctl reload sshd",
            ),
        );
    }
    let passwords = get("passwordauthentication") == "yes" || get("kbdinteractiveauthentication") == "yes";
    if get("permitrootlogin") == "yes" {
        found.push(
            Finding::new("ssh-root", if passwords { Level::Problem } else { Level::Note }, "The administrator account can log in from another computer", "\u{201c}root\u{201d} exists on every Linux PC, so attackers only have to guess the password. Log in as yourself and use sudo instead.")
                .saw("permitrootlogin yes")
                .careful("First make sure that you can log in over SSH as yourself and use sudo. Then:", "echo 'PermitRootLogin no' | sudo tee /etc/ssh/sshd_config.d/01-shield-root.conf && sudo sshd -t && sudo systemctl reload sshd", "Empty that file again, then: sudo systemctl reload sshd"),
        );
    }
    if passwords {
        found.push(
            Finding::new("ssh-passwords", Level::Note, "Remote login accepts passwords", "Passwords can be guessed; SSH keys can't. On a home network behind a router this is a small risk. If this PC can be reached from the internet, it's a big one.")
                .saw("passwordauthentication yes")
                .hand("See who tried to log in and failed:", "sudo journalctl -u sshd --since -7d --grep 'Failed|Invalid'")
                .extreme(
                    "Accept only keys. Do this only after logging in with a key has worked from every computer you use:",
                    "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | sudo tee /etc/ssh/sshd_config.d/01-shield-keys.conf && sudo sshd -t && sudo systemctl reload sshd",
                    "If your key isn't set up right, you can't log in from another computer any more. On a PC without a screen, such as a server or NAS, that means carrying a monitor and keyboard to it.",
                    "At the PC itself: sudo truncate -s0 /etc/ssh/sshd_config.d/01-shield-keys.conf, then sudo systemctl reload sshd. Keep one SSH window open while you test in another.",
                    &[SSH_DOCS],
                ),
        );
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::deep::Deep;
    use crate::host::Fake;
    use crate::{Options, Risk};

    fn unit(id: &str, active: &str, boot: &str) -> String {
        format!("Id={id}\nLoadState=loaded\nActiveState={active}\nUnitFileState={boot}\n\n")
    }
    const ALIVE: &str = "systemctl show --no-pager -p Id -- systemd-journald.service";
    fn ask(u: &[&str]) -> String {
        format!("systemctl show --no-pager -p Id,LoadState,ActiveState,UnitFileState -- {}", u.join(" "))
    }

    #[test]
    fn names_only_parts_that_are_there() {
        let all: Vec<&str> = SERVICES.iter().flat_map(|s| s.units).copied().collect();
        let t = unit("cups.service", "active", "enabled")
            + &unit("cups.socket", "active", "enabled")
            + "Id=cups-browsed.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n\n"
            + &unit("bluetooth.service", "inactive", "disabled");
        let f = go(run, &Fake::new().cmd(ALIVE, 0, "Id=x").cmd(&ask(&all), 0, &t));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].fixes[0].job.line(), "sudo systemctl disable --now cups.service cups.socket");
        assert!(matches!(skipped(run, &Fake::new()), Skip::Unknown(_)));
    }

    #[test]
    fn ssh_settings() {
        let h = Fake::new().cmd(&ask(&["sshd.service", "sshd.socket"]), 0, &unit("sshd.service", "active", "enabled"));
        assert!(matches!(skipped(ssh, &h), Skip::Unknown(_)), "not looking isn't fine");
        let with = |t: &str| look(ssh, &h, &Options { deep: Some(Deep { sshd: Some(t.into()), ..Default::default() }) });
        assert!(with("permitrootlogin prohibit-password\npasswordauthentication no\nkbdinteractiveauthentication no\n").is_empty());
        let f = with("permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords yes\n");
        assert_eq!(f.iter().map(|f| f.level).collect::<Vec<_>>(), [Level::Serious, Level::Problem, Level::Note]);
        assert_eq!(f[2].by_hand[1].risk, Risk::Extreme);
    }
}

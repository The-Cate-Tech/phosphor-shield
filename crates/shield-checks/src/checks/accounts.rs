// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Who can get in, and whether the screen locks when you walk away.

use super::{Answer, Ctx, Skip};
use crate::{Finding, Job, Level};

const ACCOUNT_DOCS: &str = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/configuring_basic_system_settings/index";

pub fn run(c: &Ctx) -> Answer {
    let h = c.h;
    let passwd = h.read("/etc/passwd").ok_or(Skip::Unknown("The list of accounts can't be read".into()))?;
    let mut found = vec![];
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() > 6 && f[2] == "0" && f[0] != "root" {
            found.push(
                Finding::new(format!("second-root-{}", f[0]), Level::Serious, format!("\u{201c}{}\u{201d} is a second administrator account in disguise", f[0]), "It has the same number as root, so it can do anything. Rocky never makes such an account. Either someone set it up long ago, or someone broke in.")
                    .saw(l)
                    .hand("See when it was last used:", format!("last {}", crate::jobs::quoted(&[f[0].to_string()]))),
            );
        }
    }
    let gdm = h.read("/etc/gdm/custom.conf").unwrap_or_default();
    let get = |k: &str| gdm.lines().map(|l| l.replace(' ', "")).find_map(|l| l.strip_prefix(k).map(String::from));
    if get("AutomaticLoginEnable=").is_some_and(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes")) {
        found.push(
            Finding::new(
                "auto-login",
                Level::Problem,
                "This PC logs in without asking for a password",
                "Whoever switches it on is inside: files, mail, saved passwords.",
            )
            .saw(format!("/etc/gdm/custom.conf: AutomaticLogin={}", get("AutomaticLogin=").unwrap_or_default()))
            .hand(
                "Switch it off in GNOME's settings, under System, then Users: \u{201c}Automatic Login\u{201d}. This opens them:",
                "gnome-control-center system",
            ),
        );
    }
    let groups = h.read("/etc/group").unwrap_or_default();
    for l in groups.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() > 3 && f[0] == "docker" && !f[3].is_empty() {
            found.push(
                Finding::new("docker-group", Level::Note, "Docker makes these accounts administrators without a password", "Anyone in the group \u{201c}docker\u{201d} can start a container that reads and changes every file on this PC. So can every program they run.")
                    .saw(format!("group docker: {}", f[3]))
                    .hand("Podman comes with Rocky, runs the same containers, and doesn't need such rights:", "podman --version")
                    .careful("Take yourself out of the group. Docker then needs sudo:", "sudo gpasswd -d \"$USER\" docker", "sudo gpasswd -a \"$USER\" docker"),
            );
        }
    }
    let Some(d) = &c.o.deep else {
        // What it saw is worth saying; that all is well, it can't.
        return if found.is_empty() {
            Err(Skip::Unknown(
                "The accounts look normal. Passwords and sudo can only be checked by an administrator. Look deeper to check them.".into(),
            ))
        } else {
            Ok(found)
        };
    };
    for n in &d.no_password {
        found.push(
            Finding::new(
                format!("no-password-{n}"),
                Level::Serious,
                format!("The account \u{201c}{n}\u{201d} has no password"),
                "Anyone at this PC can log in to it by pressing Enter.",
            )
            .hand("Give it one:", format!("sudo passwd {}", crate::jobs::quoted(std::slice::from_ref(n)))),
        );
    }
    if !d.free_sudo.is_empty() {
        found.push(
            Finding::new("free-sudo", Level::Problem, "Some accounts become administrator without a password", "Any program that runs as such an account can take over the whole PC without you noticing. Installers and cloud images often leave this behind.")
                .saw_all(d.free_sudo.clone())
                .extreme(
                    "Open the file named above in the editor that checks it before saving, and put a # in front of the line:",
                    "sudo visudo -f /etc/sudoers.d/NAME",
                    "A mistake in these files can take away everyone's way to become administrator, also yours. Always use visudo, never another editor, and read its message if it finds a mistake.",
                    "Keep a second terminal open with \u{201c}sudo -i\u{201d} already running, and take the # out again there if sudo stops working.",
                    &[ACCOUNT_DOCS, "https://www.sudo.ws/docs/man/visudo.man/"],
                ),
        );
    }
    Ok(found)
}

pub fn lock(c: &Ctx) -> Answer {
    if !c.h.var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_uppercase().contains("GNOME") {
        return Err(Skip::Unknown("Shield can only read GNOME's screen lock, from inside the desktop".into()));
    }
    let get = |s: &str, k: &str| c.h.text(&["gsettings", "get", s, k]).map(|t| t.trim().trim_start_matches("uint32 ").to_string());
    let (Some(on), Some(idle)) = (get("org.gnome.desktop.screensaver", "lock-enabled"), get("org.gnome.desktop.session", "idle-delay")) else {
        return Err(Skip::Unknown("GNOME's settings can't be read".into()));
    };
    if on == "true" && idle != "0" {
        return Ok(vec![]);
    }
    Ok(vec![Finding::new(
        "no-lock",
        Level::Note,
        "The screen doesn't lock by itself",
        "If you walk away, anyone can sit down and use this PC as you.",
    )
    .saw(format!("lock-enabled: {on}"))
    .saw(format!("idle-delay: {idle}"))
    .fix(
        "Lock after five minutes",
        "The screen goes dark after five minutes without a key or the mouse, and then asks for your password. Films keep it awake.",
        Job::LockScreen,
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::deep::Deep;
    use crate::host::Fake;
    use crate::Options;

    const P: &str = "root:x:0:0:root:/root:/bin/bash\nsam:x:1000:1000:Sam:/home/sam:/bin/bash\n";

    #[test]
    fn who_can_get_in() {
        let h = Fake::new().file("/etc/passwd", P);
        assert!(matches!(skipped(run, &h), Skip::Unknown(_)));
        let deep = |d: Deep| look(run, &h, &Options { deep: Some(d) });
        assert!(deep(Deep::default()).is_empty());
        assert_eq!(
            deep(Deep {
                no_password: vec!["mia".into()],
                free_sudo: vec!["/etc/sudoers.d/x: sam ALL=(ALL) NOPASSWD: ALL".into()],
                ..Default::default()
            })
            .len(),
            2
        );
        let h = Fake::new()
            .file("/etc/passwd", &format!("{P}toor:x:0:0::/root:/bin/bash\n"))
            .file("/etc/gdm/custom.conf", "[daemon]\nAutomaticLoginEnable = True\nAutomaticLogin=sam\n")
            .file("/etc/group", "docker:x:988:sam\nwheel:x:10:sam\n");
        assert_eq!(go(run, &h).iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["second-root-toor", "auto-login", "docker-group"]);
    }

    #[test]
    fn walking_away() {
        let pc = |on: &str, idle: &str| {
            Fake::new().env("XDG_CURRENT_DESKTOP", "GNOME").cmd("gsettings get org.gnome.desktop.screensaver lock-enabled", 0, on).cmd(
                "gsettings get org.gnome.desktop.session idle-delay",
                0,
                idle,
            )
        };
        assert!(go(lock, &pc("true\n", "uint32 300\n")).is_empty());
        assert_eq!(go(lock, &pc("true\n", "uint32 0\n")).len(), 1);
        assert_eq!(go(lock, &pc("false\n", "uint32 300\n")).len(), 1);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Who can get in, and whether the screen locks when you walk away.

use super::{Answer, Ctx, Skip};
use crate::{Finding, Host, Job, Level};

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
    if let Some((seen, kde)) = auto_login(h) {
        let (place, command) = if kde {
            ("Switch it off in KDE's settings, under Login Screen: the button \u{201c}Behavior\u{201d}, then \u{201c}Automatically log in\u{201d}. This opens them:", "systemsettings kcm_sddm")
        } else {
            (
                "Switch it off in GNOME's settings, under System, then Users: \u{201c}Automatic Login\u{201d}. This opens them:",
                "gnome-control-center system",
            )
        };
        found.push(
            Finding::new(
                "auto-login",
                Level::Problem,
                "This PC logs in without asking for a password",
                "Whoever switches it on is inside: files, mail, saved passwords.",
            )
            .saw(seen)
            .hand(place, command),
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

/// What a settings file with `[parts]` says. The last one counts. `Key[$i]=`, which KDE
/// uses for settings that are fixed, is the same key.
fn setting(text: &str, part: &str, key: &str) -> Option<String> {
    let (mut inside, mut found) = (false, None);
    for l in text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])) {
        if let Some(name) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            inside = name == part;
        } else if let (true, Some((k, v))) = (inside, l.split_once('=')) {
            if k.split('[').next().unwrap_or("").trim() == key {
                found = Some(v.trim().to_string());
            }
        }
    }
    found
}

/// The line that logs someone in without a password, and whether it's KDE's login screen.
/// A PC can have several login screens installed; only the one in use counts.
fn auto_login(h: &dyn Host) -> Option<(String, bool)> {
    let manager = h.link("/etc/systemd/system/display-manager.service");
    let used = |n: &str| manager.as_deref().is_none_or(|m| m.ends_with(&format!("/{n}.service")));
    if used("gdm") {
        let t = h.read("/etc/gdm/custom.conf").unwrap_or_default();
        if setting(&t, "daemon", "AutomaticLoginEnable").is_some_and(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes")) {
            let who = setting(&t, "daemon", "AutomaticLogin").unwrap_or_default();
            return Some((format!("/etc/gdm/custom.conf: AutomaticLogin={who}"), false));
        }
    }
    // SDDM, and the Plasma Login Manager that follows it, read the same kind of files in this order.
    for (unit, name) in [("sddm", "sddm"), ("plasmalogin", "plasmalogin")] {
        if !used(unit) {
            continue;
        }
        let mut files = vec![];
        for d in [format!("/usr/lib/{name}/{name}.conf.d"), format!("/etc/{name}.conf.d")] {
            files.extend(h.list(&d).unwrap_or_default().into_iter().map(|f| format!("{d}/{f}")));
        }
        files.push(format!("/etc/{name}.conf"));
        let last = files.into_iter().filter_map(|f| setting(&h.read(&f)?, "Autologin", "User").map(|u| (f, u))).next_back();
        if let Some((f, u)) = last.filter(|x| !x.1.is_empty()) {
            return Some((format!("{f}: User={u}"), true));
        }
    }
    None
}

/// Your own setting of KDE's screen lock, from your own file.
pub fn own_lock_setting(h: &dyn Host, key: &str) -> Option<String> {
    let dir = h.var("XDG_CONFIG_HOME").or_else(|| h.var("HOME").map(|d| format!("{d}/.config")))?;
    setting(&h.read(&format!("{dir}/kscreenlockerrc"))?, "Daemon", key)
}

fn kde_lock(h: &dyn Host) -> Answer {
    if h.var("HOME").filter(|d| h.exists(d)).is_none() {
        return Err(Skip::Unknown("KDE's settings can't be read".into()));
    }
    let all = h.read("/etc/xdg/kscreenlockerrc").unwrap_or_default();
    let get = |k: &str| own_lock_setting(h, k).or_else(|| setting(&all, "Daemon", k));
    // Without a line there, KDE locks after five minutes.
    let on = get("Autolock").is_none_or(|v| !matches!(v.to_lowercase().as_str(), "false" | "0" | "no" | "off"));
    let minutes = get("Timeout").unwrap_or_else(|| "5".into());
    if on && minutes != "0" {
        return Ok(vec![]);
    }
    Ok(vec![no_lock().saw(format!("kscreenlockerrc: Autolock={on}")).saw(format!("kscreenlockerrc: Timeout={minutes}")).fix(
        "Lock after five minutes",
        "The screen locks after five minutes without a key or the mouse, and then asks for your password. Films keep it awake.",
        Job::LockScreenKde,
    )])
}

fn no_lock() -> Finding {
    Finding::new("no-lock", Level::Note, "The screen doesn't lock by itself", "If you walk away, anyone can sit down and use this PC as you.")
}

pub fn lock(c: &Ctx) -> Answer {
    let desktop = c.h.var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_uppercase();
    if desktop.split(':').any(|d| d == "KDE") {
        return kde_lock(c.h);
    }
    if !desktop.contains("GNOME") {
        return Err(Skip::Unknown("Shield can only read the screen lock of GNOME and KDE Plasma, from inside the desktop".into()));
    }
    let get = |s: &str, k: &str| c.h.text(&["gsettings", "get", s, k]).map(|t| t.trim().trim_start_matches("uint32 ").to_string());
    let (Some(on), Some(idle)) = (get("org.gnome.desktop.screensaver", "lock-enabled"), get("org.gnome.desktop.session", "idle-delay")) else {
        return Err(Skip::Unknown("GNOME's settings can't be read".into()));
    };
    if on == "true" && idle != "0" {
        return Ok(vec![]);
    }
    Ok(vec![no_lock().saw(format!("lock-enabled: {on}")).saw(format!("idle-delay: {idle}")).fix(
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

    #[test]
    fn walking_away_from_kde() {
        let pc = |mine: &str| Fake::new().env("XDG_CURRENT_DESKTOP", "KDE").env("HOME", "/home/sam").file("/home/sam/.config/kscreenlockerrc", mine);
        for fine in ["", "[Daemon]\nTimeout=10\n", "[Other]\nAutolock=false\n", "[Daemon]\nAutolock=true\nTimeout=1\n"] {
            assert!(go(lock, &pc(fine)).is_empty(), "{fine}");
        }
        for bad in ["[Daemon]\nAutolock=false\n", "[Daemon]\nTimeout=0\n", "[Daemon]\nAutolock[$i]=false\n"] {
            assert_eq!(go(lock, &pc(bad))[0].fixes[0].job, Job::LockScreenKde, "{bad}");
        }
        let company = || pc("").file("/etc/xdg/kscreenlockerrc", "[Daemon]\nAutolock=false\n");
        assert_eq!(go(lock, &company()).len(), 1);
        assert!(go(lock, &company().file("/home/sam/.config/kscreenlockerrc", "[Daemon]\nAutolock=true\n")).is_empty(), "your own setting wins");
        assert!(matches!(skipped(lock, &Fake::new().env("XDG_CURRENT_DESKTOP", "KDE")), Skip::Unknown(_)));
        assert!(matches!(skipped(lock, &Fake::new().env("XDG_CURRENT_DESKTOP", "sway")), Skip::Unknown(_)));
    }

    #[test]
    fn kde_logs_in_by_itself() {
        let who = |h: Fake| auto_login(&h);
        let sddm = "/etc/systemd/system/display-manager.service";
        let on = "[Autologin]\nRelogin=false\nSession=plasma\nUser=sam\n";
        let pc = || Fake::new().symlink(sddm, "/usr/lib/systemd/system/sddm.service");
        assert!(who(pc().file("/etc/sddm.conf", on)).unwrap().1);
        assert!(who(pc().file("/etc/sddm.conf.d/kde_settings.conf", on)).is_some());
        assert!(who(pc().file("/etc/sddm.conf.d/a.conf", on).file("/etc/sddm.conf", "[Autologin]\nUser=\n")).is_none(), "the last file counts");
        assert!(who(pc().file("/etc/sddm.conf", "[Autologin]\n#User=sam\n[Users]\nUser=sam\n")).is_none());
        assert!(who(pc().file("/etc/gdm/custom.conf", "[daemon]\nAutomaticLoginEnable=true\n")).is_none(), "GDM isn't in use here");
        let gdm = Fake::new().symlink(sddm, "/usr/lib/systemd/system/gdm.service").file("/etc/sddm.conf", on);
        assert!(who(gdm).is_none(), "SDDM isn't in use here");
        let new = Fake::new().symlink(sddm, "/usr/lib/systemd/system/plasmalogin.service").file("/etc/plasmalogin.conf", on);
        assert!(who(new).is_some());
    }
}

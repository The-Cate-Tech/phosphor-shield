// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! The things Shield can do, and nothing else. A job turns into its commands here and
//! only here: the window, the terminal and the helper that runs as root all use these
//! same lines, so what you read is what runs (D12). Nothing here can lock you out for
//! good, stop the PC from starting or lose a file; such steps are only explained (D14).

use crate::host::{run_for, Host, Out};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "job", rename_all = "kebab-case")]
pub enum Job {
    // As administrator, through the helper.
    LookForUpdates,
    InstallSecurityUpdates,
    FirewallOn,
    /// `what` is `service:NAME` or `port:NUMBER/PROTOCOL`.
    CloseFirewall {
        zone: String,
        what: String,
    },
    /// `units`: those of the service's parts that this PC has. systemd refuses the whole
    /// command when one of them isn't there.
    ServiceOff {
        service: String,
        units: Vec<String>,
    },
    EnforceSelinux,
    KernelSwitch {
        key: String,
    },
    StrongCrypto,
    DisableRepo {
        repo: String,
    },
    // As you, without a password.
    LockScreen,
    /// The same on KDE Plasma.
    LockScreenKde,
    MakePrivate {
        path: String,
    },
}

pub const ROOT_JOBS: [&str; 9] = [
    "look-for-updates",
    "install-security-updates",
    "firewall-on",
    "close-firewall",
    "service-off",
    "enforce-selinux",
    "kernel-switch",
    "strong-crypto",
    "disable-repo",
];

/// Something in the background that not everybody needs.
pub struct Service {
    pub key: &'static str,
    /// The service first, then whatever would start it again.
    pub units: &'static [&'static str],
    pub name: &'static str,
    /// Why it's there and who can reach it.
    pub about: &'static str,
    /// What stops working without it.
    pub without: &'static str,
}

pub const SERVICES: [Service; 13] = [
    Service { key: "printing", units: &["cups.service", "cups.socket", "cups.path", "cups-browsed.service"], name: "Printing", about: "The print service (CUPS) runs all the time so that programs can print. On Rocky it only takes jobs from this PC.", without: "Nothing can print from this PC." },
    Service { key: "printer-search", units: &["cups-browsed.service"], name: "Searching for shared printers", about: "Listens to the network for printers that other computers share. Serious holes were found in it in 2024. They are fixed, but few people need it.", without: "Printers that another computer shares no longer appear by themselves." },
    Service { key: "ssh", units: &["sshd.service", "sshd.socket"], name: "Remote login (SSH)", about: "Lets people log in to this PC from another computer. It's the door that strangers on the internet try first.", without: "You can't log in to this PC from another computer any more, and programs that copy files over SSH stop too." },
    Service { key: "windows-sharing", units: &["smb.service", "nmb.service"], name: "File sharing with Windows (Samba)", about: "Offers folders on this PC to other computers.", without: "Other computers can't open this PC's shared folders." },
    Service { key: "nfs", units: &["nfs-server.service"], name: "File sharing with Linux (NFS)", about: "Offers folders on this PC to other computers.", without: "Other computers can't open this PC's NFS shares." },
    Service { key: "rpcbind", units: &["rpcbind.service", "rpcbind.socket"], name: "rpcbind", about: "An old helper for NFS version 3. It answers anyone on the network.", without: "NFS version 3 stops working. Version 4, the usual one, doesn't need it." },
    Service { key: "cockpit", units: &["cockpit.socket"], name: "Managing this PC from a browser (Cockpit)", about: "A web page with full control of this PC, behind your password.", without: "The page on port 9090 is gone." },
    Service { key: "remote-desktop", units: &["gnome-remote-desktop.service"], name: "Remote desktop", about: "Lets another computer see and use this PC's login screen and desktop.", without: "You can't reach this PC's login screen from another computer." },
    Service { key: "bluetooth", units: &["bluetooth.service"], name: "Bluetooth", about: "Radio for headphones, mice and phones close by.", without: "Bluetooth headphones, keyboards, mice and controllers stop working. Don't do this with a Bluetooth keyboard or mouse as your only one." },
    Service { key: "network-names", units: &["avahi-daemon.service", "avahi-daemon.socket"], name: "Announcing this PC on the network (Avahi)", about: "Tells every device on the network this PC's name, and finds printers and speakers.", without: "Printers and speakers may not be found by themselves, and names that end in .local stop working." },
    Service { key: "mobile-modem", units: &["ModemManager.service"], name: "Mobile modems", about: "Looks for a SIM card modem and talks to it.", without: "Internet through a built-in SIM card or a USB modem stops working." },
    Service { key: "telnet", units: &["telnet.socket"], name: "Telnet", about: "Remote login from before encryption: passwords travel in plain sight. Use SSH instead.", without: "Nobody can log in with telnet." },
    Service { key: "ftp", units: &["vsftpd.service"], name: "FTP server", about: "File transfer from before encryption: passwords usually travel in plain sight.", without: "Nobody can fetch or drop files with FTP." },
];

pub fn service(key: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.key == key)
}

/// Protections in the kernel that Rocky has on by itself: name, value, what it stops.
pub const SWITCHES: [(&str, u32, &str); 8] = [
    ("kernel.randomize_va_space", 2, "Programs load at an unpredictable place in memory, which makes break-ins much harder"),
    ("kernel.kptr_restrict", 1, "Hides where the kernel sits in memory"),
    ("kernel.unprivileged_bpf_disabled", 1, "Keeps ordinary programs from loading code into the kernel"),
    ("kernel.perf_event_paranoid", 2, "Keeps ordinary programs from measuring the kernel"),
    ("fs.protected_symlinks", 1, "Stops a classic trick with links in shared folders"),
    ("fs.protected_hardlinks", 1, "Stops the same trick with hard links"),
    ("fs.protected_regular", 1, "Stops planted files in shared folders"),
    ("net.ipv4.tcp_syncookies", 1, "Keeps the network going when someone floods it"),
];

fn plain(s: &str, more: &str) -> bool {
    !s.is_empty() && s.len() < 256 && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || more.contains(c))
}

fn opening(what: &str) -> Option<String> {
    let (kind, v) = what.split_once(':')?;
    match kind {
        "service" if plain(v, "._-") => Some(format!("service={v}")),
        "port" => {
            let (n, p) = v.split_once('/')?;
            let number = |s: &str| s.len() < 6 && s.parse::<u16>().is_ok_and(|n| n > 0);
            (matches!(p, "tcp" | "udp" | "sctp" | "dccp") && n.split('-').count() < 3 && n.split('-').all(number)).then(|| format!("port={v}"))
        }
        _ => None,
    }
}

type Words = Vec<(String, String)>;

impl Job {
    pub fn name(&self) -> &'static str {
        match self {
            Job::LookForUpdates => "look-for-updates",
            Job::InstallSecurityUpdates => "install-security-updates",
            Job::FirewallOn => "firewall-on",
            Job::CloseFirewall { .. } => "close-firewall",
            Job::ServiceOff { .. } => "service-off",
            Job::EnforceSelinux => "enforce-selinux",
            Job::KernelSwitch { .. } => "kernel-switch",
            Job::StrongCrypto => "strong-crypto",
            Job::DisableRepo { .. } => "disable-repo",
            Job::LockScreen => "lock-screen",
            Job::LockScreenKde => "lock-screen-kde",
            Job::MakePrivate { .. } => "make-private",
        }
    }

    pub fn args(&self) -> Vec<String> {
        match self {
            Job::CloseFirewall { zone, what } => vec![zone.clone(), what.clone()],
            Job::ServiceOff { service, units } => [std::slice::from_ref(service), units].concat(),
            Job::KernelSwitch { key: x } | Job::DisableRepo { repo: x } | Job::MakePrivate { path: x } => {
                vec![x.clone()]
            }
            _ => vec![],
        }
    }

    /// A job as the helper gets it: from a command line, so nothing in it is trusted.
    pub fn parse(name: &str, args: &[String]) -> Result<Job, String> {
        let one = || match args {
            [a] => Ok(a.clone()),
            _ => Err(format!("{name} needs exactly one thing to work on")),
        };
        let job = match name {
            "close-firewall" => match args {
                [z, w] => Job::CloseFirewall { zone: z.clone(), what: w.clone() },
                _ => return Err("close-firewall needs a zone and what to close".into()),
            },
            "service-off" => match args {
                [s, u @ ..] => Job::ServiceOff { service: s.clone(), units: u.to_vec() },
                _ => return Err("service-off needs a service".into()),
            },
            "kernel-switch" => Job::KernelSwitch { key: one()? },
            "disable-repo" => Job::DisableRepo { repo: one()? },
            _ if !args.is_empty() => return Err(format!("{name} takes nothing after it")),
            "look-for-updates" => Job::LookForUpdates,
            "install-security-updates" => Job::InstallSecurityUpdates,
            "firewall-on" => Job::FirewallOn,
            "enforce-selinux" => Job::EnforceSelinux,
            "strong-crypto" => Job::StrongCrypto,
            _ => return Err(format!("no such job: {name}")),
        };
        job.valid()?;
        Ok(job)
    }

    /// The shape of what a job is given.
    pub fn valid(&self) -> Result<(), String> {
        let good = match self {
            Job::CloseFirewall { zone, what } => plain(zone, "_-") && opening(what).is_some(),
            Job::ServiceOff { service: s, units } => {
                service(s).is_some_and(|s| !units.is_empty() && units.len() <= s.units.len() && units.iter().all(|u| s.units.contains(&u.as_str())))
            }
            Job::KernelSwitch { key } => SWITCHES.iter().any(|s| s.0 == key),
            Job::DisableRepo { repo } => plain(repo, "._:-+"),
            Job::MakePrivate { path } => {
                path.starts_with('/') && !path.chars().any(char::is_control) && path.split('/').skip(1).all(|p| !matches!(p, "" | "." | ".."))
            }
            _ => true,
        };
        if good {
            Ok(())
        } else {
            Err(format!("{} can't work on {:?}", self.name(), self.args().join(" ")))
        }
    }

    pub fn needs_root(&self) -> bool {
        ROOT_JOBS.contains(&self.name())
    }

    /// Its commands, in order, word by word, each with what it means.
    pub fn steps(&self) -> Vec<Words> {
        let p = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Words>();
        const DNF: (&str, &str) = ("dnf", "Rocky's program for installing and updating software");
        const CTL: (&str, &str) = ("systemctl", "the program that starts and stops services");
        match self {
            Job::LookForUpdates => {
                vec![p(&[DNF, ("makecache", "fetch the lists of what's new"), ("--refresh", "even if the ones here look recent")])]
            }
            Job::InstallSecurityUpdates => vec![p(&[
                DNF,
                ("upgrade", "install newer versions"),
                ("--security", "only updates that fix a security hole, and what they need"),
                ("--refresh", "look for the newest ones first"),
                ("--assumeyes", "don't ask again; you agree here instead"),
            ])],
            Job::FirewallOn => {
                vec![p(&[CTL, ("enable", "start it with the PC"), ("--now", "and start it right away"), ("firewalld.service", "Rocky's firewall")])]
            }
            Job::CloseFirewall { zone, what } => {
                let (z, r) = (format!("--zone={zone}"), format!("--remove-{}", opening(what).unwrap_or_default()));
                let one = |more: &[(&str, &str)]| {
                    let mut v = p(&[("firewall-cmd", "controls the firewall")]);
                    v.extend(p(more));
                    v.extend(p(&[(&z, "the group of rules it's in"), (&r, "stop letting this in from the network")]));
                    v
                };
                vec![one(&[("--permanent", "from the next restart on")]), one(&[])]
            }
            Job::ServiceOff { units, .. } => {
                let mut v = p(&[CTL, ("disable", "don't start it with the PC any more"), ("--now", "and stop it right away")]);
                for u in units {
                    v.extend(p(&[(u, if u.ends_with(".service") { "the service" } else { "what would start it again" })]));
                }
                vec![v]
            }
            Job::EnforceSelinux => vec![p(&[("setenforce", "switches SELinux between protecting and only watching"), ("1", "protecting")])],
            Job::KernelSwitch { key } => {
                let (n, about) = SWITCHES.iter().find(|s| s.0 == key).map_or((0, ""), |s| (s.1, s.2));
                vec![p(&[("sysctl", "reads and sets the kernel's switches"), ("-w", "set this one:"), (&format!("{key}={n}"), about)])]
            }
            Job::StrongCrypto => vec![p(&[
                ("update-crypto-policies", "chooses which encryption the whole PC accepts"),
                ("--set", "from now on:"),
                ("DEFAULT", "Rocky's normal rules, without the old and broken kinds"),
            ])],
            Job::DisableRepo { repo } => vec![p(&[
                DNF,
                ("config-manager", "change where it gets software from"),
                ("--set-disabled", "stop using this source, but keep its settings"),
                (repo, "the source"),
            ])],
            Job::LockScreen => {
                let set = |schema: &str, key: &str, v: &str, about: &str| {
                    p(&[("gsettings", "changes GNOME's settings"), ("set", "to this:"), (schema, "the part"), (key, about), (v, "the new value")])
                };
                vec![
                    set("org.gnome.desktop.screensaver", "lock-enabled", "true", "ask for your password after the screen went dark"),
                    set("org.gnome.desktop.session", "idle-delay", "300", "seconds without a key or the mouse until it goes dark"),
                ]
            }
            Job::LockScreenKde => {
                let set = |key: &str, about: &str, v: &str, new: &str| {
                    p(&[
                        ("kwriteconfig6", "changes KDE's settings"),
                        ("--file", "in this file:"),
                        ("kscreenlockerrc", "the screen lock's"),
                        ("--group", "in this part:"),
                        ("Daemon", "the lock itself"),
                        ("--key", "this setting:"),
                        (key, about),
                        (v, new),
                    ])
                };
                vec![
                    set("Autolock", "lock by itself", "true", "yes"),
                    set("Timeout", "minutes without a key or the mouse until it locks", "5", "five"),
                    p(&[
                        ("busctl", "talks to programs that are running"),
                        ("--user", "yours, not the system's"),
                        ("call", "ask one to do something:"),
                        ("org.freedesktop.ScreenSaver", "KDE's screen lock"),
                        ("/ScreenSaver", "its only part"),
                        ("org.kde.screensaver", "its own commands"),
                        ("configure", "read the settings again"),
                    ]),
                ]
            }
            Job::MakePrivate { path } => vec![p(&[
                ("chmod", "changes who may use a file"),
                ("go-rwx", "nobody but you may read, change or open it"),
                (path, "the file or folder"),
            ])],
        }
    }

    /// Words of all steps, each once, for "what each word means".
    pub fn parts(&self) -> Words {
        let mut all: Words = vec![];
        for w in self.steps().into_iter().flatten() {
            if !all.contains(&w) {
                all.push(w);
            }
        }
        all
    }

    pub fn commands(&self) -> Vec<Vec<String>> {
        self.steps().into_iter().map(|s| s.into_iter().map(|p| p.0).collect()).collect()
    }

    /// The commands as you would type them, one on each line.
    pub fn line(&self) -> String {
        self.commands().iter().map(|c| format!("{}{}", if self.needs_root() { "sudo " } else { "" }, quoted(c))).collect::<Vec<_>>().join("\n")
    }

    /// How to take it back, in words. `None`: it can't be, and `lasting_text` says more.
    pub fn undo_text(&self) -> Option<&'static str> {
        match self {
            Job::LookForUpdates | Job::InstallSecurityUpdates => None,
            _ => Some("Shield notes how it was before and can put it back."),
        }
    }

    pub fn lasting_text(&self) -> &'static str {
        match self {
            Job::InstallSecurityUpdates => "Shield can't take updates back. Phosphor Rewind can. Save your work first, and restart afterwards.",
            _ => "Nothing to undo: it only fetches lists.",
        }
    }

    /// What a person should know about waiting, or about losing the connection.
    pub fn takes(&self) -> Option<&'static str> {
        match self {
            Job::InstallSecurityUpdates => Some("This can take many minutes. Don't switch the PC off."),
            Job::KernelSwitch { .. } | Job::EnforceSelinux => Some("It lasts until the next restart. The steps by hand say how to keep it."),
            Job::FirewallOn => Some("Programs that other devices reach on this PC, such as a media server, may need to be let through again."),
            _ => None,
        }
    }

    /// Would this cut the line you're working over? Asked by the program you use, which knows.
    pub fn cuts_ssh(&self) -> bool {
        matches!(self, Job::ServiceOff { service, .. } if service == "ssh")
            || matches!(self, Job::CloseFirewall { what, .. } if what == "service:ssh" || what.starts_with("port:22/"))
    }

    /// Is this job called for right now? The helper asks before it acts.
    pub fn ready(&self, h: &dyn Host) -> Result<(), String> {
        self.valid()?;
        match self {
            Job::FirewallOn if h.text(&["systemctl", "is-active", "firewalld.service"]).is_some() => Err("the firewall is already on".into()),
            Job::CloseFirewall { zone, what } => {
                let q = format!("--query-{}", opening(what).unwrap_or_default());
                let z = format!("--zone={zone}");
                if h.text(&["firewall-cmd", &z, &q]).is_some() || h.text(&["firewall-cmd", "--permanent", &z, &q]).is_some() {
                    Ok(())
                } else {
                    Err("the firewall doesn't let that in, so there is nothing to close".into())
                }
            }
            Job::ServiceOff { service: s, .. } => {
                if service(s).is_some_and(|s| units(h, s.units).iter().any(|u| u.active || u.boot)) {
                    Ok(())
                } else {
                    Err("it's already off".into())
                }
            }
            Job::EnforceSelinux if h.text(&["getenforce"]).unwrap_or_default().trim() != "Permissive" => {
                Err("SELinux isn't in watch-only mode".into())
            }
            Job::KernelSwitch { key } => {
                let want = SWITCHES.iter().find(|s| s.0 == key).map_or(0, |s| s.1);
                match switch(h, key) {
                    Some(v) if v < want => Ok(()),
                    Some(_) => Err("that protection is already on".into()),
                    None => Err("this kernel doesn't have that switch".into()),
                }
            }
            Job::DisableRepo { repo } => {
                if crate::checks::sources::repos(h).iter().any(|r| r.id == *repo && r.enabled) {
                    Ok(())
                } else {
                    Err(format!("there is no software source called {repo} switched on"))
                }
            }
            Job::MakePrivate { path } => {
                let real = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
                if real.as_os_str() != path.as_str() {
                    return Err(format!("{path} is reached through a link; the real place is {}", real.display()));
                }
                match h.mode(path) {
                    Some(m) if m & 0o077 != 0 => Ok(()),
                    _ => Err(format!("only you can use {path} already")),
                }
            }
            _ => Ok(()),
        }
    }

    /// How things are now, for taking the job back.
    fn notes(&self, h: &dyn Host) -> Vec<String> {
        let get = |argv: &[&str]| h.text(argv).unwrap_or_default().trim().to_string();
        match self {
            Job::FirewallOn => units(h, &["firewalld.service"]).iter().map(Unit::note).collect(),
            Job::ServiceOff { service: s, .. } => service(s).map_or(vec![], |s| units(h, s.units).iter().map(Unit::note).collect()),
            Job::CloseFirewall { zone, what } => {
                let (z, q) = (format!("--zone={zone}"), format!("--query-{}", opening(what).unwrap_or_default()));
                let mut v = vec![];
                if h.text(&["firewall-cmd", "--permanent", &z, &q]).is_some() {
                    v.push("permanent".into());
                }
                if h.text(&["firewall-cmd", &z, &q]).is_some() {
                    v.push("now".into());
                }
                v
            }
            Job::KernelSwitch { key } => switch(h, key).map(|v| v.to_string()).into_iter().collect(),
            Job::StrongCrypto => vec![get(&["update-crypto-policies", "--show"])],
            Job::LockScreen => vec![
                get(&["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"]),
                get(&["gsettings", "get", "org.gnome.desktop.session", "idle-delay"]).trim_start_matches("uint32 ").to_string(),
            ],
            // `-`: not set, so KDE's own default counted.
            Job::LockScreenKde => ["Autolock", "Timeout"]
                .iter()
                .map(|k| crate::checks::accounts::own_lock_setting(h, k).filter(|v| plain(v, ".")).unwrap_or_else(|| "-".into()))
                .collect(),
            Job::MakePrivate { path } => h.mode(path).map(|m| format!("{:o}", m & 0o7777)).into_iter().collect(),
            _ => vec![],
        }
    }
}

pub fn switch(h: &dyn Host, key: &str) -> Option<u32> {
    h.read(&format!("/proc/sys/{}", key.replace('.', "/")))?.trim().parse().ok()
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Unit {
    pub id: String,
    pub there: bool,
    pub active: bool,
    /// Starts with the PC.
    pub boot: bool,
}

impl Unit {
    fn note(&self) -> String {
        format!("{} {} {}", self.id, if self.boot { "boot" } else { "-" }, if self.active { "on" } else { "-" })
    }
}

pub fn units(h: &dyn Host, which: &[&str]) -> Vec<Unit> {
    let mut argv = vec!["systemctl", "show", "--no-pager", "-p", "Id,LoadState,ActiveState,UnitFileState", "--"];
    argv.extend(which);
    let mut all: Vec<Unit> = vec![];
    for (k, v) in h.text(&argv).unwrap_or_default().lines().filter_map(|l| l.split_once('=')) {
        if k == "Id" {
            all.push(Unit { id: v.into(), ..Default::default() });
        }
        let Some(u) = all.last_mut() else { continue };
        match k {
            "LoadState" => u.there = v == "loaded",
            "ActiveState" => u.active = matches!(v, "active" | "activating" | "reloading"),
            "UnitFileState" => u.boot = matches!(v, "enabled" | "enabled-runtime"),
            _ => {}
        }
    }
    let mut seen = std::collections::HashSet::new();
    all.retain(|u| u.there && seen.insert(u.id.clone()));
    all
}

pub fn quoted(words: &[String]) -> String {
    words
        .iter()
        .map(|w| {
            if !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=:,./_-~".contains(c)) {
                w.clone()
            } else {
                format!("'{}'", w.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// One line of the journal of changes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// `S4`: made as administrator. `U2`: made as you.
    pub id: String,
    pub time: u64,
    pub uid: u32,
    pub job: Job,
    pub command: String,
    pub worked: bool,
    /// How it was before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    /// This line says that another one was taken back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undoes: Option<String>,
}

impl Record {
    /// The commands that take it back. Only from Shield's own notes, never from the person asking.
    pub fn undo(&self) -> Option<Vec<Vec<String>>> {
        if self.undoes.is_some() || self.before.is_empty() {
            return None;
        }
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        let first = self.before[0].as_str();
        let steps: Vec<Vec<String>> = match &self.job {
            Job::FirewallOn => vec![c(&["systemctl", "disable", "--now", "firewalld.service"])],
            Job::ServiceOff { service: s, .. } => {
                let known = service(s)?.units;
                let had = |what: &str| {
                    self.before
                        .iter()
                        .filter_map(|l| l.split_once(' ').filter(|x| known.contains(&x.0) && x.1.split(' ').any(|w| w == what)).map(|x| x.0))
                        .collect::<Vec<&str>>()
                };
                let mut v = vec![];
                for (verb, list) in [("enable", had("boot")), ("start", had("on"))] {
                    if !list.is_empty() {
                        v.push(c(&[&["systemctl", verb][..], &list].concat()));
                    }
                }
                v
            }
            Job::CloseFirewall { zone, what } => {
                let (z, a) = (format!("--zone={zone}"), format!("--add-{}", opening(what)?));
                let mut v = vec![];
                if self.before.iter().any(|b| b == "permanent") {
                    v.push(c(&["firewall-cmd", "--permanent", &z, &a]));
                }
                if self.before.iter().any(|b| b == "now") {
                    v.push(c(&["firewall-cmd", &z, &a]));
                }
                v
            }
            Job::EnforceSelinux => vec![c(&["setenforce", "0"])],
            Job::KernelSwitch { key } => vec![c(&["sysctl", "-w", &format!("{key}={}", first.parse::<u32>().ok()?)])],
            Job::StrongCrypto if plain(first, ":_-") && first != "DEFAULT" => vec![c(&["update-crypto-policies", "--set", first])],
            Job::DisableRepo { repo } => vec![c(&["dnf", "config-manager", "--set-enabled", repo])],
            Job::LockScreen => vec![
                c(&["gsettings", "set", "org.gnome.desktop.screensaver", "lock-enabled", first]),
                c(&["gsettings", "set", "org.gnome.desktop.session", "idle-delay", self.before.get(1)?]),
            ],
            Job::LockScreenKde => {
                let back = |k: &str, v: &str| {
                    let mut w = vec!["kwriteconfig6", "--file", "kscreenlockerrc", "--group", "Daemon", "--key", k];
                    w.extend(if v == "-" { ["--delete", ""] } else { ["--", v] });
                    c(&w)
                };
                vec![
                    back("Autolock", first),
                    back("Timeout", self.before.get(1)?),
                    c(&["busctl", "--user", "call", "org.freedesktop.ScreenSaver", "/ScreenSaver", "org.kde.screensaver", "configure"]),
                ]
            }
            Job::MakePrivate { path } => vec![c(&["chmod", first, path])],
            _ => return None,
        };
        (!steps.is_empty()).then_some(steps)
    }
}

const LONG: Duration = Duration::from_secs(6 * 3600);

/// Run a job here and now, as whoever we are. Stops at the first step that fails.
/// Returns what it printed and the notes for undoing it.
pub fn perform(job: &Job, h: &dyn Host) -> Result<(Out, Vec<String>), String> {
    job.ready(h)?;
    let mut before = job.notes(h);
    if before.is_empty() && job.undo_text().is_some() {
        before.push("as it was".into());
    }
    let mut all = Out { code: Some(0), ..Default::default() };
    for cmd in job.commands() {
        let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
        // Never cut short: a half-done update is worse than a slow one.
        match run_for(&argv, LONG) {
            Ok(o) => {
                all.out.push_str(&o.out);
                all.err.push_str(&o.err);
                all.code = o.code;
            }
            Err(e) => {
                all.err.push_str(&format!("{} {e}\n", cmd[0]));
                all.code = None;
            }
        }
        if !all.ok() {
            break;
        }
    }
    // The person can't look for themselves without a password, so look here, as administrator.
    if let (Job::CloseFirewall { .. }, true) = (job, all.ok()) {
        if !job.notes(h).is_empty() {
            all.code = Some(1);
            all.err.push_str("The firewall still lets it in. Another part of its settings may open it too.\n");
        }
    }
    Ok((all, before))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Fake;

    pub fn all() -> Vec<Job> {
        let s = String::from;
        let mut v = vec![
            Job::LookForUpdates,
            Job::InstallSecurityUpdates,
            Job::FirewallOn,
            Job::CloseFirewall { zone: s("public"), what: s("service:cockpit") },
            Job::CloseFirewall { zone: s("FedoraWorkstation"), what: s("port:1025-65535/tcp") },
            Job::EnforceSelinux,
            Job::StrongCrypto,
            Job::DisableRepo { repo: s("epel") },
            Job::LockScreen,
            Job::LockScreenKde,
            Job::MakePrivate { path: s("/home/sam/.ssh/id_ed25519") },
        ];
        v.extend(SERVICES.iter().map(|x| Job::ServiceOff { service: s(x.key), units: x.units.iter().map(|u| s(u)).collect() }));
        v.extend(SWITCHES.iter().map(|x| Job::KernelSwitch { key: s(x.0) }));
        v
    }

    #[test]
    fn every_root_job_survives_the_trip_to_the_helper() {
        let mut names = std::collections::HashSet::new();
        for j in all() {
            assert!(!j.steps().is_empty() && j.parts().iter().all(|p| !p.0.is_empty() && !p.1.is_empty()), "{j:?}");
            if j.needs_root() {
                assert_eq!(Job::parse(j.name(), &j.args()).unwrap(), j);
                names.insert(j.name());
            } else {
                assert!(Job::parse(j.name(), &j.args()).is_err(), "{j:?} must never run as root");
            }
        }
        assert_eq!(names.len(), ROOT_JOBS.len());
    }

    #[test]
    fn nothing_odd_gets_through() {
        for (n, a) in [
            ("close-firewall", vec!["public", "service:--panic-on"]),
            ("close-firewall", vec!["--panic-on", "service:ssh"]),
            ("close-firewall", vec!["public", "port:0/tcp"]),
            ("close-firewall", vec!["public", "port:99999/tcp"]),
            ("close-firewall", vec!["public", "port:22/tcp;x"]),
            ("close-firewall", vec!["public", "port:1-2-3/tcp"]),
            ("close-firewall", vec!["public"]),
            ("service-off", vec!["dbus"]),
            ("service-off", vec!["ssh"]),
            ("service-off", vec!["ssh", "dbus.service"]),
            ("service-off", vec!["ssh", "sshd.service", "sshd.service", "sshd.service"]),
            ("kernel-switch", vec!["kernel.sysrq"]),
            ("kernel-switch", vec!["kernel.randomize_va_space=0"]),
            ("disable-repo", vec!["*"]),
            ("disable-repo", vec!["--all"]),
            ("make-private", vec!["/etc/passwd"]),
            ("firewall-on", vec!["x"]),
            ("reboot", vec![]),
        ] {
            let a: Vec<String> = a.into_iter().map(String::from).collect();
            assert!(Job::parse(n, &a).is_err(), "{n} {a:?}");
        }
        assert!(Job::MakePrivate { path: "/home/a/../b".into() }.valid().is_err());
    }

    /// The promise at the top of this file.
    #[test]
    fn no_job_is_an_extreme_one() {
        for j in all() {
            for c in j.commands() {
                assert!(!crate::checks::looks_extreme(&quoted(&c)), "{c:?}");
            }
        }
    }

    fn state(id: &str, active: &str, boot: &str) -> String {
        format!("Id={id}\nLoadState=loaded\nActiveState={active}\nUnitFileState={boot}\n\n")
    }

    #[test]
    fn switching_a_service_back_on_leaves_the_rest_as_it_was() {
        let q = "systemctl show --no-pager -p Id,LoadState,ActiveState,UnitFileState -- cups.service cups.socket cups.path cups-browsed.service";
        let t =
            state("cups.service", "active", "disabled") + &state("cups.socket", "inactive", "enabled") + &state("cups.path", "inactive", "disabled");
        let h = Fake::new().cmd(q, 0, &t);
        let job = Job::ServiceOff { service: "printing".into(), units: vec!["cups.service".into()] };
        assert!(job.ready(&h).is_ok());
        let r = Record { id: "S1".into(), time: 0, uid: 0, before: job.notes(&h), job, command: String::new(), worked: true, undoes: None };
        assert_eq!(r.undo().unwrap(), [vec!["systemctl", "enable", "cups.socket"], vec!["systemctl", "start", "cups.service"]]);
    }

    #[test]
    fn what_is_already_right_is_left_alone() {
        let h = Fake::new().file("/proc/sys/kernel/randomize_va_space", "2\n").file("/proc/sys/kernel/kptr_restrict", "0\n");
        assert!(Job::KernelSwitch { key: "kernel.randomize_va_space".into() }.ready(&h).is_err());
        assert!(Job::KernelSwitch { key: "kernel.kptr_restrict".into() }.ready(&h).is_ok());
        assert!(Job::FirewallOn.ready(&Fake::new().cmd("systemctl is-active firewalld.service", 0, "active")).is_err());
        assert!(Job::CloseFirewall { zone: "public".into(), what: "service:x".into() }.ready(&Fake::new()).is_err());
    }

    #[test]
    fn undo_puts_back_what_was_noted() {
        let r = |job: Job, before: &[&str]| {
            Record {
                id: "S1".into(),
                time: 0,
                uid: 0,
                job,
                command: String::new(),
                worked: true,
                before: before.iter().map(|s| s.to_string()).collect(),
                undoes: None,
            }
            .undo()
        };
        let close = Job::CloseFirewall { zone: "public".into(), what: "port:8096/tcp".into() };
        assert_eq!(r(close, &["now"]).unwrap(), [["firewall-cmd", "--zone=public", "--add-port=8096/tcp"]]);
        assert_eq!(r(Job::StrongCrypto, &["LEGACY"]).unwrap(), [["update-crypto-policies", "--set", "LEGACY"]]);
        assert_eq!(r(Job::StrongCrypto, &["--x"]), None);
        assert_eq!(r(Job::KernelSwitch { key: "kernel.kptr_restrict".into() }, &["0"]).unwrap(), [["sysctl", "-w", "kernel.kptr_restrict=0"]]);
        assert_eq!(r(Job::InstallSecurityUpdates, &[]), None);
        let kde = r(Job::LockScreenKde, &["false", "-"]).unwrap();
        assert!(kde[0].ends_with(&["--".into(), "false".into()]) && kde[1].ends_with(&["--delete".into(), "".into()]) && kde.len() == 3);
    }

    #[test]
    fn knows_what_would_cut_the_line() {
        assert!(Job::ServiceOff { service: "ssh".into(), units: vec![] }.cuts_ssh());
        assert!(!Job::ServiceOff { service: "printing".into(), units: vec![] }.cuts_ssh());
        assert!(Job::CloseFirewall { zone: "public".into(), what: "service:ssh".into() }.cuts_ssh());
    }

    #[test]
    fn quoting() {
        assert_eq!(quoted(&["a".into(), "b c'd".into()]), r"a 'b c'\''d'");
    }
}

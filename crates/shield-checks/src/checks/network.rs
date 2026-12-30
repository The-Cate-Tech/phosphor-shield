// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! What the rest of the network can reach on this PC: the firewall, and who listens behind it.

use super::{Answer, Ctx, Skip};
use crate::{Finding, Host, Job, Level};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Zone {
    pub name: String,
    pub accepts_all: bool,
    pub cards: Vec<String>,
    pub services: Vec<String>,
    pub ports: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Wall {
    Off,
    On(Vec<Zone>),
    /// On, but its rules can't be read, and why.
    Hidden(String),
}

/// What the firewall lets in. Its rules are only read as administrator (D17).
pub fn wall(c: &Ctx) -> Wall {
    let on = |u: &str| c.h.run(&["systemctl", "is-active", u]).map(|o| o.out.trim().to_string());
    match on("firewalld.service") {
        Err(e) => return Wall::Hidden(format!("systemctl {e}")),
        Ok(s) if s == "active" => {}
        Ok(s) if s.is_empty() => return Wall::Hidden("systemctl gave no answer".into()),
        Ok(_) if ["nftables.service", "iptables.service"].iter().any(|u| on(u).is_ok_and(|s| s == "active")) => {
            return Wall::Hidden("This PC uses rules of its own instead of Rocky's firewalld. Shield can't judge those.".into())
        }
        Ok(_) => return Wall::Off,
    }
    match &c.o.deep {
        Some(d) if !d.zones.is_empty() => Wall::On(d.zones.iter().map(|(n, t)| zone(n, t)).collect()),
        Some(_) => Wall::Hidden("The firewall is on, but didn't tell its rules.".into()),
        None => Wall::Hidden("The firewall is on. What it lets in can only be read by an administrator. Look deeper to check that.".into()),
    }
}

fn zone(name: &str, t: &str) -> Zone {
    let get = |k: &str| t.lines().find_map(|l| l.trim().strip_prefix(k)).unwrap_or("").split_whitespace().map(String::from).collect::<Vec<_>>();
    Zone { name: name.into(), accepts_all: get("target:") == ["ACCEPT"], cards: get("interfaces:"), services: get("services:"), ports: get("ports:") }
}

type Range = (u16, u16, String);

fn range(p: &str) -> Option<Range> {
    let (n, proto) = p.split_once('/')?;
    let (a, b) = n.split_once('-').unwrap_or((n, n));
    Some((a.parse().ok()?, b.parse().ok()?, proto.into()))
}

/// The ports behind firewalld's name for a service, from its own files.
fn service_ports(h: &dyn Host, name: &str) -> Vec<Range> {
    let read = |d: &str| h.read(&format!("{d}/firewalld/services/{name}.xml"));
    let t = read("/etc").or_else(|| read("/usr/lib")).unwrap_or_default();
    let attr = |l: &str, k: &str| l.split_once(&format!("{k}=\"")).and_then(|x| x.1.split('"').next()).map(String::from);
    t.split('<').filter(|l| l.starts_with("port ")).filter_map(|l| range(&format!("{}/{}", attr(l, "port")?, attr(l, "protocol")?))).collect()
}

pub fn firewall(c: &Ctx) -> Answer {
    let zones = match wall(c) {
        Wall::Hidden(e) => return Err(Skip::Unknown(e)),
        Wall::Off => {
            let f = Finding::new(
                "firewall-off",
                Level::Serious,
                "The firewall is off",
                "A firewall decides what other devices may reach on this PC. Without it, every program that listens can be reached by everyone on the same network, also in a caf\u{e9} or hotel.",
            );
            return Ok(vec![if c.h.exists("/usr/lib/systemd/system/firewalld.service") {
                f.fix(
                    "Switch the firewall on",
                    "Turns on Rocky's own firewall with its normal rules. Browsing, mail and games keep working.",
                    Job::FirewallOn,
                )
            } else {
                f.careful(
                    "Rocky's firewall isn't installed. This installs it and switches it on. If other devices use programs on this PC, such as a media server, those have to be let through again:",
                    "sudo dnf install firewalld && sudo systemctl enable --now firewalld",
                    "sudo systemctl disable --now firewalld",
                )
            }]);
        }
        Wall::On(z) => z,
    };
    let mut found = vec![];
    for z in &zones {
        let at = if z.cards.is_empty() { "it's the zone for new connections".to_string() } else { format!("in use on {}", z.cards.join(", ")) };
        // Tailscale's own card belongs in the trusted zone when someone wants that.
        let real: Vec<&String> = z
            .cards
            .iter()
            .filter(|c| !["lo", "tailscale0"].contains(&c.as_str()) && !["virbr", "docker", "br-", "podman"].iter().any(|p| c.starts_with(p)))
            .collect();
        if z.accepts_all && !real.is_empty() {
            found.push(
                Finding::new(
                    format!("open-zone-{}", z.name),
                    Level::Serious,
                    format!("The firewall lets everything in on {}", real.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")),
                    format!("That connection is in the zone \u{201c}{}\u{201d}, which stops nothing. It's meant for a cable between your own PCs, not for a network others are on.", z.name),
                )
                .saw(format!("zone {}: target ACCEPT, {at}", z.name))
                .careful(
                    "Move it to Rocky's normal zone until the next restart, and see whether everything still works. To keep it, choose the zone in GNOME's network settings under Identity:",
                    &format!("sudo firewall-cmd --zone=public --change-interface={}", real[0]),
                    &format!("sudo firewall-cmd --zone={} --change-interface={}", z.name, real[0]),
                ),
            );
        }
        for p in &z.ports {
            let Some((a, b, _)) = range(p) else { continue };
            if b - a >= 1000 {
                found.push(
                    Finding::new(
                        format!("open-range-{}-{p}", z.name),
                        Level::Problem,
                        format!("The firewall leaves {} ports open", b - a + 1),
                        "A range this wide lets in any program that happens to listen there, also ones you never heard of.",
                    )
                    .saw(format!("zone {}: {p}, {at}", z.name))
                    .fix(
                        "Close that range",
                        "Programs that other devices reach through it stop answering. You can let single ones back in later.",
                        Job::CloseFirewall { zone: z.name.clone(), what: format!("port:{p}") },
                    ),
                );
            }
        }
    }
    Ok(found)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Listener {
    pub proto: String,
    pub address: String,
    pub port: u16,
    /// The service or program group it belongs to.
    pub who: String,
}

/// `ss -tulnHe`: also tells an ordinary account which service holds each port.
pub fn listeners(h: &dyn Host) -> Result<Vec<Listener>, Skip> {
    let o = h.run(&["ss", "-tulnHe"]).map_err(|e| Skip::Unknown(format!("ss {e}")))?;
    if !o.ok() {
        return Err(Skip::Unknown(format!("ss: {}", o.err.lines().next().unwrap_or("no answer"))));
    }
    Ok(o.out.lines().filter_map(listener).collect())
}

fn listener(l: &str) -> Option<Listener> {
    let w: Vec<&str> = l.split_whitespace().collect();
    let (address, port) = w.get(4)?.rsplit_once(':')?;
    let who = w.iter().find_map(|x| x.strip_prefix("cgroup:")).unwrap_or("");
    Some(Listener { proto: w[0].into(), address: address.trim_matches(['[', ']']).into(), port: port.parse().ok()?, who: owner(who) })
}

/// `/user.slice/.../app-gnome-jellyfin-123.scope` as `jellyfin`.
fn owner(cgroup: &str) -> String {
    let last = cgroup.split('/').rfind(|p| p.ends_with(".service") || p.ends_with(".scope") || p.ends_with(".socket")).unwrap_or("");
    let n = last.rsplit_once('.').map_or(last, |x| x.0);
    let n = n.strip_prefix("app-").unwrap_or(n);
    let n = n.strip_prefix("gnome-").unwrap_or(n);
    n.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches('-').split('@').next().unwrap_or("").replace("\\x2d", "-")
}

fn docker(l: &Listener) -> bool {
    l.who.starts_with("docker") || l.who == "containerd"
}

fn local(a: &str) -> bool {
    let a = a.split('%').next().unwrap_or(a);
    a.starts_with("127.") || a == "::1" || a.starts_with("::ffff:127.")
}

/// Ports people meet, what's usually behind them, and whether strangers there are a danger.
const KNOWN: [(u16, &str, Option<&str>); 30] = [
    (21, "FTP", Some("Passwords travel in plain sight.")),
    (22, "SSH, remote login", None),
    (23, "Telnet, remote login", Some("Passwords travel in plain sight.")),
    (53, "a name server (DNS)", None),
    (80, "a web server", None),
    (111, "rpcbind, for old NFS", Some("Few people need it, and it tells strangers what else runs here.")),
    (139, "Windows file sharing (Samba)", None),
    (443, "a web server", None),
    (445, "Windows file sharing (Samba)", None),
    (631, "printing (CUPS)", None),
    (2049, "Linux file sharing (NFS)", None),
    (2375, "Docker's control port", Some("Anyone who reaches it can take over this PC. There's no password.")),
    (3000, "a web app", None),
    (3306, "a database (MySQL or MariaDB)", Some("A database should only be reached by programs on this PC.")),
    (3389, "remote desktop", None),
    (5000, "a web app", None),
    (5432, "a database (PostgreSQL)", Some("A database should only be reached by programs on this PC.")),
    (5900, "remote desktop (VNC)", Some("VNC is often unencrypted, with a short password or none.")),
    (6379, "a database (Redis)", Some("Redis often has no password. Strangers look for it all day.")),
    (7860, "an AI web app", Some("These often have no password at all.")),
    (8000, "a web app", None),
    (8080, "a web app or llama.cpp", None),
    (8096, "Jellyfin, a media server", None),
    (8188, "ComfyUI, for AI pictures", Some("It has no password and can run code from its add-ons.")),
    (8888, "a web app, often Jupyter", None),
    (9090, "Cockpit, managing this PC from a browser", None),
    (11211, "memcached", Some("It has no password.")),
    (11434, "Ollama, local AI", Some("It has no password. Anyone who reaches it can use your graphics card and delete your models.")),
    (27017, "a database (MongoDB)", Some("It often has no password.")),
    (53317, "LocalSend, file sharing", None),
];

/// Everybody's PC talks on these to find its address and its neighbors.
const ORDINARY: [u16; 5] = [68, 546, 323, 5353, 5355];

/// The program, where it listens, what closes it, and whether Docker opened it.
type Door = (Listener, Vec<String>, Vec<Job>, bool);

pub fn reachable(c: &Ctx) -> Answer {
    let h = c.h;
    let all = listeners(h)?;
    let wall = wall(c);
    let through: Vec<(Range, String, String)> = match &wall {
        Wall::On(z) => z
            .iter()
            .flat_map(|z| {
                let s = z.services.iter().flat_map(|s| service_ports(h, s).into_iter().map(move |r| (r, z.name.clone(), format!("service:{s}"))));
                let p = z.ports.iter().filter_map(|p| Some((range(p)?, z.name.clone(), format!("port:{p}"))));
                s.chain(p).collect::<Vec<_>>()
            })
            .collect(),
        Wall::Off => vec![],
        // Docker's ports are open whatever the firewall says; about the rest, no answer.
        Wall::Hidden(e) if !all.iter().any(|l| !local(&l.address) && docker(l)) => {
            let n = all.iter().filter(|l| !local(&l.address) && l.proto == "tcp").map(|l| l.port).collect::<BTreeSet<_>>().len();
            return Err(Skip::Unknown(format!(
                "{} for connections. {e}",
                if n == 1 { "1 program waits".into() } else { format!("{n} programs wait") }
            )));
        }
        Wall::Hidden(_) => vec![],
    };
    let all_open: BTreeSet<String> = match &wall {
        Wall::On(z) => z.iter().filter(|z| z.accepts_all).flat_map(|z| z.cards.clone()).collect(),
        _ => Default::default(),
    };
    // One finding for each program and port, however many addresses it listens on.
    let mut seen: BTreeMap<(u16, String), Door> = BTreeMap::new();
    for l in all.iter().filter(|l| !local(&l.address) && !ORDINARY.contains(&l.port)) {
        // Containers' ports are forwarded before firewalld's rules get to see them.
        let docker = docker(l);
        let doors: Vec<&(Range, String, String)> = through.iter().filter(|(r, ..)| r.2 == l.proto && (r.0..=r.1).contains(&l.port)).collect();
        let tail = l.address.starts_with("100.") || l.address.starts_with("fd7a:115c:a1e0:");
        let on_open_card = !all_open.is_empty() && (l.address == "0.0.0.0" || l.address == "*" || l.address == "::");
        if wall != Wall::Off && !docker && doors.is_empty() && !on_open_card {
            continue;
        }
        // UDP programs pick a passing port for their own questions; only an opened door counts.
        if l.proto == "udp" && doors.is_empty() && !docker && l.port >= 32768 {
            continue;
        }
        let e = seen.entry((l.port, l.proto.clone())).or_insert((l.clone(), vec![], vec![], docker));
        e.1.push(format!("{} {}:{}{}", l.proto, l.address, l.port, if tail { " (Tailscale only)" } else { "" }));
        for (r, zone, what) in doors {
            let job = Job::CloseFirewall { zone: zone.clone(), what: what.clone() };
            // Closing a wide range has its own finding.
            if r.1 - r.0 < 1000 && !e.2.contains(&job) {
                e.2.push(job);
            }
        }
    }
    let mut found = vec![];
    for ((port, proto), (l, evidence, jobs, docker)) in seen {
        let known = KNOWN.iter().find(|k| k.0 == port);
        let danger = known.and_then(|k| k.2);
        let only_cards = evidence.iter().all(|e| e.ends_with("(Tailscale only)"));
        let level = match (danger, port) {
            _ if only_cards => Level::Note,
            (Some(_), 2375) => Level::Serious,
            (Some(_), _) => Level::Problem,
            _ => Level::Note,
        };
        let who = match (l.who.as_str(), known) {
            ("", Some(k)) => format!("Something, probably {},", k.1),
            ("", None) => "A program".to_string(),
            (w, _) => w.to_string(),
        };
        let mut what = format!("{who} waits for connections on port {port}, and other devices on your network can reach it.");
        if let Some(k) = known.filter(|_| !l.who.is_empty()) {
            what.push_str(&format!(" That port is usually {}.", k.1));
        }
        if let Some(d) = danger {
            what.push_str(&format!(" {d}"));
        }
        if docker {
            what.push_str(" It runs in a container. Docker opens its ports past the firewall, so closing it there doesn't help.");
        }
        what.push_str(" If you use it from another device, that's how it should be. If you don't know it, close it.");
        let mut f = Finding::new(
            format!("port-{port}-{proto}"),
            level,
            format!("{} can be reached from the network", if l.who.is_empty() { format!("Port {port}") } else { format!("{} (port {port})", l.who) }),
            what,
        )
        .saw_all(evidence);
        for j in jobs {
            f = f.fix("Close it in the firewall", "Other devices can't reach it any more. It keeps working on this PC itself.", j);
        }
        if docker {
            f = f.hand(
                "See which container it is. To keep one to this PC, publish its port as 127.0.0.1:PORT:PORT:",
                "docker ps --format 'table {{.Names}}\\t{{.Ports}}'",
            );
        }
        found.push(f.hand("See exactly which program it is:", format!("sudo ss -tulnp 'sport = :{port}'")));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::deep::Deep;
    use crate::host::Fake;
    use crate::Options;

    fn on() -> Fake {
        Fake::new()
            .cmd("systemctl is-active firewalld.service", 0, "active\n")
            .file("/usr/lib/firewalld/services/ssh.xml", "<service>\n  <port protocol=\"tcp\" port=\"22\"/>\n</service>")
    }
    fn off() -> Fake {
        Fake::new().cmd("systemctl is-active firewalld.service", 3, "inactive\n")
    }
    fn rules(zone: &str, target: &str, services: &str, ports: &str) -> Options {
        let t = format!("{zone} (default, active)\n  target: {target}\n  interfaces: enp5s0\n  sources: \n  services: {services}\n  ports: {ports}\n  protocols: \n  source-ports: \n");
        Options { deep: Some(Deep { zones: vec![(zone.into(), t)], ..Default::default() }) }
    }
    const SS: &str = "ss -tulnHe";

    #[test]
    fn a_wall_that_is_off_or_open() {
        let bare = &go(firewall, &off())[0];
        assert!(bare.id == "firewall-off" && bare.fixes.is_empty() && bare.by_hand.len() == 1, "nothing to switch on yet");
        assert_eq!(go(firewall, &off().file("/usr/lib/systemd/system/firewalld.service", ""))[0].fixes.len(), 1);
        assert!(matches!(skipped(firewall, &off().cmd("systemctl is-active nftables.service", 0, "active")), Skip::Unknown(_)));
        assert!(matches!(skipped(firewall, &on()), Skip::Unknown(_)), "an ordinary scan never asks firewalld for its rules");
        assert!(look(firewall, &on(), &rules("public", "default", "ssh", "")).is_empty());
        assert_eq!(look(firewall, &on(), &rules("trusted", "ACCEPT", "", ""))[0].level, Level::Serious);
        let f = look(firewall, &on(), &rules("FedoraWorkstation", "default", "ssh", "1025-65535/udp 1025-65535/tcp"));
        assert_eq!((f.len(), f[0].title.as_str()), (2, "The firewall leaves 64511 ports open"));
        assert!(matches!(skipped(firewall, &Fake::new()), Skip::Unknown(_)));
    }

    #[test]
    fn only_what_really_can_be_reached() {
        let lines = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/system.slice/sshd.service <->\n\
                     tcp LISTEN 0 128 [::]:22 [::]:* ino:2 sk:2 cgroup:/system.slice/sshd.service v6only:1 <->\n\
                     tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* ino:3 sk:3 cgroup:/system.slice/cups.service <->\n\
                     tcp LISTEN 0 128 *:8096 *:* ino:4 sk:4 cgroup:/system.slice/jellyfin.service <->\n\
                     udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* ino:6 sk:6 cgroup:/system.slice/avahi-daemon.service <->\n";
        let docker = "tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* ino:5 sk:5 cgroup:/system.slice/docker.service <->\n";
        let ids = |f: &[Finding]| f.iter().map(|f| f.id.clone()).collect::<Vec<_>>();
        let both = format!("{lines}{docker}");
        let f = look(reachable, &on().cmd(SS, 0, &both), &rules("public", "default", "ssh", ""));
        assert_eq!(ids(&f), ["port-22-tcp", "port-6379-tcp"], "Jellyfin is behind the firewall; Docker goes around it");
        assert_eq!((f[0].evidence.len(), f[0].fixes.len(), f[1].fixes.len()), (2, 1, 0));
        assert_eq!(f[1].level, Level::Problem);
        // Without the rules: only what is open for sure.
        assert_eq!(ids(&go(reachable, &on().cmd(SS, 0, &both))), ["port-6379-tcp"]);
        match skipped(reachable, &on().cmd(SS, 0, lines)) {
            Skip::Unknown(w) => assert!(w.starts_with("2 programs wait for connections."), "{w}"),
            e => panic!("{e:?}"),
        }
        let f = go(reachable, &off().cmd(SS, 0, &both));
        assert_eq!(f.len(), 3);
        assert!(f.iter().any(|f| f.title.starts_with("jellyfin (port 8096)")));
    }

    #[test]
    fn whose_port_it_is() {
        for (c, n) in [
            ("/system.slice/sshd.service", "sshd"),
            ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-steam-4242.scope", "steam"),
            ("/system.slice/system-x.slice/foo@bar.service", "foo"),
            ("unreachable:1", ""),
        ] {
            assert_eq!(owner(c), n);
        }
    }
}

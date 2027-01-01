// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! A made-up PC with believable gaps, for pictures and for trying the window without
//! touching anything: `PHOSPHOR_SHIELD_DEMO=1 phosphor-shield`. The real checks run on it.

use shield_checks::deep::Deep;
use shield_checks::host::Fake;

pub fn on() -> bool {
    std::env::var_os("PHOSPHOR_SHIELD_DEMO").is_some()
}

pub fn deep() -> Deep {
    let zone = "public (default, active)\n  target: default\n  interfaces: enp5s0\n  services: dhcpv6-client ssh\n  ports: 11434/tcp\n";
    Deep {
        zones: vec![("public".into(), zone.into())],
        sshd: Some("permitrootlogin prohibit-password\npasswordauthentication yes\n".into()),
        ..Default::default()
    }
}

pub fn pc() -> Fake {
    let kernel = "6.12.0-264.29.1.el10_3.x86_64";
    let unit = |id: &str, on: bool| {
        format!(
            "Id={id}\nLoadState=loaded\nActiveState={}\nUnitFileState={}\n\n",
            if on { "active" } else { "inactive" },
            if on { "enabled" } else { "disabled" }
        )
    };
    let all: Vec<&str> = shield_checks::jobs::SERVICES.iter().flat_map(|s| s.units).copied().collect();
    let ask = |u: &str| format!("systemctl show --no-pager -p Id,LoadState,ActiveState,UnitFileState -- {u}");
    let evr = |p: &str| format!("rpm -q --qf %{{EPOCH}}:%{{VERSION}}-%{{RELEASE}}\n {p}");
    let signed: String = (0..40).map(|n| format!("lib{n}\tRocky\tRSA/SHA256\t(none)\t(none)\t(none)\n")).collect();
    let mut h = Fake::new()
        .env("XDG_CURRENT_DESKTOP", "GNOME")
        .env("HOME", "/home/sam")
        .perm("/home/sam", 0o040700)
        .file("/etc/hostname", "kitchen-pc")
        .file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsam:x:1000:1000:Sam:/home/sam:/bin/bash\n")
        .file("/etc/os-release", "PRETTY_NAME=\"Rocky Linux 10.3 (Red Quartz)\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.3\"\n")
        .file("/proc/sys/kernel/osrelease", kernel)
        .file(&format!("/lib/modules/{kernel}/vmlinuz"), "")
        .file("/proc/cmdline", "root=/dev/mapper/rl-root ro quiet")
        .file("/usr/bin/ls", "")
        .file("/sys/firmware/efi/x", "")
        .file("/sys/devices/system/cpu/vulnerabilities/meltdown", "Not affected")
        .file("/etc/dnf/dnf.conf", "gpgcheck=1\n")
        .file("/etc/yum.repos.d/rocky.repo", "[baseos]\nname=Rocky Linux 10 - BaseOS\ngpgcheck=1\n")
        .file("/etc/selinux/config", "SELINUX=enforcing\n")
        .file("/etc/rsyslog.conf", "*.emerg action(type=\"omusrmsg\" users=\"*\")\n")
        .file("/usr/lib/firewalld/services/ssh.xml", "<port protocol=\"tcp\" port=\"22\"/>")
        .aged("/var/cache/dnf/baseos.solv", 7200)
        .cmd("dnf -q -C updateinfo list --security --updates", 0, "RLSA-2026:110775 Important/Sec. glibc-2.39-147.el10_3.2.x86_64\nRLSA-2026:110775 Important/Sec. glibc-common-2.39-147.el10_3.2.x86_64\nRLSA-2026:114365 Important/Sec. expat-2.7.3-2.el10_3.11.x86_64\nRLSA-2026:109207 Moderate/Sec. glib2-2.80.4-22.el10_3.24.x86_64\n")
        .cmd(&evr("glibc"), 0, "(none):2.39-147.el10_3\n")
        .cmd(&evr("rsyslog"), 0, "(none):8.2604.0-5.el10_3.4\n")
        .cmd(&evr("sssd-common"), 1, "package sssd-common is not installed\n")
        .cmd(&ask("rsyslog.service"), 0, &unit("rsyslog.service", true))
        .cmd(&ask("sshd.service sshd.socket"), 0, &unit("sshd.service", true))
        .cmd(&ask(&all.join(" ")), 0, &(unit("cups.service", true) + &unit("cups.socket", true) + &unit("sshd.service", true)))
        .cmd("systemctl show --no-pager -p Id -- systemd-journald.service", 0, "Id=systemd-journald.service")
        .cmd("systemctl is-active firewalld.service", 0, "active")
        .cmd("ss -tulnHe", 0, "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/system.slice/sshd.service <->\ntcp LISTEN 0 4096 *:11434 *:* ino:2 sk:2 cgroup:/system.slice/ollama.service <->\n")
        .cmd("dnf -C repoquery --extras --qf %{name}\t%{from_repo}", 0, "")
        .cmd("getenforce", 0, "Enforcing")
        .cmd("mokutil --sb-state", 0, "SecureBoot disabled")
        .cmd("fwupdmgr get-updates --json --no-metadata-check --no-unreported-check", 2, "{\"Error\":{\"Message\":\"No updatable devices\"}}")
        .cmd("update-crypto-policies --show", 0, "DEFAULT")
        .cmd("lsblk -J -s -o NAME,TYPE,MOUNTPOINTS", 0, r#"{"blockdevices":[{"name":"rl-home","type":"lvm","mountpoints":["/home"],"children":[{"name":"luks","type":"crypt"}]}]}"#)
        .cmd("gsettings get org.gnome.desktop.screensaver lock-enabled", 0, "true")
        .cmd("gsettings get org.gnome.desktop.session idle-delay", 0, "uint32 300")
        .cmd("rpm -qa --qf %{NAME}\t%{VENDOR}\t%{RSAHEADER:pgpsig}\t%{DSAHEADER:pgpsig}\t%{SIGPGP:pgpsig}\t%{SIGGPG:pgpsig}\n", 0, &signed);
    for s in shield_checks::jobs::SWITCHES {
        h = h.file(&format!("/proc/sys/{}", s.0.replace('.', "/")), &s.1.to_string());
    }
    h
}

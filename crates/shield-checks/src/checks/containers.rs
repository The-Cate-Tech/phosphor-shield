// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Docker, when it's here: the two ways it hands out the whole PC.

use super::{Answer, Ctx, Skip};
use crate::{Finding, Level};

pub fn run(c: &Ctx) -> Answer {
    let h = c.h;
    let sock = ["/run/docker.sock", "/var/run/docker.sock"].iter().find_map(|p| h.mode(p).map(|m| (*p, m)));
    if sock.is_none() && !h.exists("/usr/bin/dockerd") {
        if !h.exists("/usr/bin") {
            return Err(Skip::Unknown("Shield can't see which programs are installed".into()));
        }
        return Err(Skip::Absent("Docker isn't on this PC".into()));
    }
    const ABOUT: &str = "Who can talk to Docker can start a container that reads and changes every file on this PC.";
    let mut found = vec![];
    if let Some((p, m)) = sock.filter(|s| s.1 & 0o006 != 0) {
        found.push(
            Finding::new("docker-open", Level::Serious, "Every account on this PC controls Docker", ABOUT)
                .saw(format!("{p} has mode {:o}", m & 0o777))
                .careful(
                    "Close it again. If it comes back open after a restart, a settings file of yours does it:",
                    &format!("sudo chmod o-rw {p}"),
                    &format!("sudo chmod o+rw {p}"),
                ),
        );
    }
    let conf = h.read("/etc/docker/daemon.json").unwrap_or_default();
    if conf.contains("tcp://") && !conf.contains("tcp://127.") && !conf.contains("\"tlsverify\": true") {
        found.push(
            Finding::new("docker-network", Level::Serious, "Docker takes orders from the network", format!("{ABOUT} Here that's everyone who can reach this PC, without a password."))
                .saw_all(conf.lines().filter(|l| l.contains("tcp://")).map(|l| format!("/etc/docker/daemon.json: {}", l.trim())))
                .hand("Look at the settings. The entry with tcp:// under \u{201c}hosts\u{201d} is the one. Docker's own page explains safer ways: https://docs.docker.com/engine/security/protect-access/", "less /etc/docker/daemon.json"),
        );
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;

    #[test]
    fn docker() {
        assert!(matches!(skipped(run, &Fake::new().file("/usr/bin/ls", "")), Skip::Absent(_)));
        let h = |m: u32| Fake::new().perm("/run/docker.sock", 0o140000 | m);
        assert!(go(run, &h(0o660)).is_empty());
        assert_eq!(go(run, &h(0o666)).len(), 1);
        assert_eq!(go(run, &h(0o660).file("/etc/docker/daemon.json", "{\"hosts\": [\"tcp://0.0.0.0:2375\"]}")).len(), 1);
    }
}

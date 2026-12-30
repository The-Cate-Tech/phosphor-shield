// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Protections of the system itself: SELinux, Secure Boot, the processor, the kernel, encryption.

use super::{Answer, Ctx, Skip};
use crate::host::Fail;
use crate::jobs::{switch, SWITCHES};
use crate::{Finding, Job, Level};
use serde_json::Value;

const SELINUX_DOCS: &str = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_selinux/index";
const BOOT_DOCS: &str = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_monitoring_and_updating_the_kernel/index";

pub fn selinux(c: &Ctx) -> Answer {
    let now = c.h.text(&["getenforce"]).ok_or(Skip::Unknown("getenforce didn't answer".into()))?;
    let set = c.h.read("/etc/selinux/config").unwrap_or_default();
    let set = set.lines().find_map(|l| l.trim().strip_prefix("SELINUX=")).unwrap_or("").trim().to_lowercase();
    const ABOUT: &str = "SELinux keeps every service in its own box, so that a break-in at one doesn't reach the rest of the PC.";
    let back = |f: Finding| {
        f.extreme(
            "Set it to protect again from the next restart on:",
            "sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
            "After SELinux was off, every file has to get its label again. The first start takes long and restarts once more. If labels are wrong, you may not be able to log in.",
            "Hold a key at start to get the menu, press e, and add enforcing=0 at the end of the line that begins with linux. That starts the PC once with SELinux only watching.",
            &[SELINUX_DOCS],
        )
        .hand("Phosphor Doctor, if you have it, can say what SELinux blocked, so there's no need to switch it off:", "phosphor-doctor scan --deep")
    };
    match now.trim() {
        "Enforcing" if matches!(set.as_str(), "permissive" | "disabled") => Ok(vec![back(
            Finding::new(
                "selinux-next",
                Level::Problem,
                "SELinux stops protecting at the next restart",
                format!("{ABOUT} It's on now, but its settings file says otherwise."),
            )
            .saw(format!("/etc/selinux/config: SELINUX={set}")),
        )]),
        "Enforcing" => Ok(vec![]),
        "Permissive" => {
            let mut f =
                Finding::new("selinux-watching", Level::Serious, "SELinux only watches and stops nothing", ABOUT).saw("getenforce: Permissive").fix(
                    "Switch the protection on now",
                    "SELinux blocks again what it only noted down until now. If a program stops working, take this back and look why first.",
                    Job::EnforceSelinux,
                );
            if set != "enforcing" {
                f = back(f.saw(format!("/etc/selinux/config: SELINUX={set}")));
            }
            Ok(vec![f])
        }
        "Disabled" => Ok(vec![back(Finding::new("selinux-off", Level::Serious, "SELinux is off", ABOUT).saw("getenforce: Disabled"))]),
        x => Err(Skip::Unknown(format!("getenforce said {x:?}"))),
    }
}

pub fn secure_boot(c: &Ctx) -> Answer {
    if !c.h.exists("/sys/firmware/efi") {
        return Err(Skip::Absent("This PC starts the old way (BIOS), without Secure Boot".into()));
    }
    let o = c.h.run(&["mokutil", "--sb-state"]).map_err(|e| Skip::Unknown(format!("mokutil {e}")))?;
    let t = o.both();
    if t.contains("SecureBoot enabled") {
        return Ok(vec![]);
    }
    if !t.contains("SecureBoot disabled") {
        return Err(Skip::Unknown(t.lines().next().unwrap_or("mokutil gave no answer").to_string()));
    }
    let nvidia = c.h.exists("/proc/driver/nvidia/version");
    let mut what = String::from("Secure Boot checks that nobody swapped the program that starts your PC. It mostly guards against someone who gets their hands on the PC, or a virus that wants to survive a reinstall.");
    if nvidia {
        what.push_str(" This PC uses NVIDIA's driver. Its key has to be accepted first, or the screen stays black with Secure Boot on. Phosphor Drivers walks you through that.");
    }
    Ok(vec![Finding::new("secure-boot-off", Level::Note, "Secure Boot is off", what)
        .saw(t.lines().next().unwrap_or(""))
        .hand("See which drivers would need a key of their own. An empty list means none:", "for m in $(lsmod | awk 'NR>1{print $1}'); do modinfo -F signer $m 2>/dev/null | grep -qi 'rocky\\|red hat' || echo $m; done")
        .extreme(
            "Restart straight into the PC's setup screen, where Secure Boot is switched on:",
            "sudo systemctl reboot --firmware-setup",
            "With drivers that aren't signed, such as NVIDIA's, the screen can stay black or the PC may not start. The setup screen also holds other settings that can stop a PC from starting. Change only Secure Boot.",
            "Go back into the setup screen (usually Del or F2 while starting) and switch Secure Boot off again.",
            &[BOOT_DOCS],
        )])
}

const BUGS: &str = "/sys/devices/system/cpu/vulnerabilities";

pub fn processor(c: &Ctx) -> Answer {
    let names = c.h.list(BUGS).ok_or(Skip::Unknown("The kernel doesn't say which processor weaknesses it knows".into()))?;
    let bad: Vec<String> = names
        .iter()
        .filter_map(|n| c.h.read(&format!("{BUGS}/{n}")).map(|t| format!("{n}: {}", t.trim())))
        .filter(|l| l.contains(": Vulnerable"))
        .collect();
    // "Mitigation: ...; BHI: Vulnerable" has a hole as well, though the rest is covered.
    let line = c.h.read("/proc/cmdline").unwrap_or_default();
    let off = line.split_whitespace().any(|w| w == "mitigations=off");
    if off {
        return Ok(vec![Finding::new("mitigations-off", Level::Serious, "Protection against processor weaknesses is switched off", "Someone started this PC with mitigations=off, usually for a little more speed. A web page or program can then read what others keep in memory, such as passwords.")
            .saw(format!("kernel started with: {}", line.trim()))
            .saw_all(bad)
            .extreme(
                "Take that setting out again. It counts from the next restart:",
                "sudo grubby --update-kernel=ALL --remove-args=mitigations=off",
                "This changes how every installed kernel starts. A typing mistake here can stop the PC from starting, so copy it exactly and don't add anything.",
                "sudo grubby --update-kernel=ALL --args=mitigations=off",
                &[BOOT_DOCS, "https://docs.kernel.org/admin-guide/hw-vuln/index.html"],
            )]);
    }
    if bad.is_empty() {
        return Ok(vec![]);
    }
    Ok(vec![Finding::new("processor-holes", Level::Problem, format!("{} of the processor {} covered", crate::many(bad.len(), "weakness").replace("weaknesss", "weaknesses"), if bad.len() == 1 { "isn't" } else { "aren't" }), "Processors have design mistakes that let one program peek at another. The kernel covers most of them, but for these it needs newer code for the processor itself. It comes with updates of the system and of the PC's firmware.")
        .saw_all(bad)
        .hand("Get the newest processor code Rocky has, then restart:", "sudo dnf upgrade --refresh microcode_ctl linux-firmware")
        .hand("See whether the PC's maker has newer firmware. This only looks:", "fwupdmgr get-updates")])
}

pub fn firmware(c: &Ctx) -> Answer {
    // --no-metadata-check: use the list that's here and don't go to the internet for a newer one.
    let o = match c.h.run(&["fwupdmgr", "get-updates", "--json", "--no-metadata-check", "--no-unreported-check"]) {
        Err(Fail::Missing) => return Err(Skip::Unknown("fwupd, which knows about firmware, isn't installed".into())),
        Err(e) => return Err(Skip::Unknown(format!("fwupdmgr {e}"))),
        Ok(o) => o,
    };
    let v: Value = serde_json::from_str(o.out.trim()).unwrap_or_default();
    let Some(devices) = v["Devices"].as_array() else {
        let e = v["Error"]["Message"].as_str().unwrap_or("").to_string();
        if e.contains("No updat") || e.contains("no updat") || o.code == Some(2) {
            return Ok(vec![]);
        }
        return Err(Skip::Unknown(if e.is_empty() { "fwupd gave no answer".into() } else { format!("fwupd: {e}") }));
    };
    let waiting: Vec<String> = devices
        .iter()
        .filter_map(|d| {
            let r = d["Releases"].as_array()?.first()?;
            Some(format!(
                "{}: {} to {} ({})",
                d["Name"].as_str()?,
                d["Version"].as_str().unwrap_or("?"),
                r["Version"].as_str()?,
                r["Urgency"].as_str().unwrap_or("urgency not given")
            ))
        })
        .collect();
    if waiting.is_empty() {
        return Ok(vec![]);
    }
    Ok(vec![Finding::new("firmware-updates", Level::Problem, "Newer firmware is ready for this PC", "Firmware is the software inside the hardware. It runs before Linux does, so a hole there is below every other protection.")
        .saw_all(waiting)
        .hand("Read what each update changes. This only looks:", "fwupdmgr get-updates")
        .extreme(
            "Install them. A laptop has to be plugged in and charged:",
            "fwupdmgr update",
            "If the power fails or the PC is switched off while firmware is being written, the PC may never start again. Some updates also change setup settings, or ask for the BitLocker or drive recovery key.",
            "Most firmware can't be put back. Copy your important files first, and write down the drive's recovery key.",
            &["https://fwupd.org/"],
        )])
}

pub fn switches(c: &Ctx) -> Answer {
    let have: Vec<_> = SWITCHES.iter().filter_map(|s| switch(c.h, s.0).map(|v| (s, v))).collect();
    if have.is_empty() {
        return Err(Skip::Unknown("The kernel's switches can't be read".into()));
    }
    Ok(have
        .into_iter()
        .filter(|(s, v)| *v < s.1)
        .map(|(s, v)| {
            Finding::new(
                format!("switch-{}", s.0),
                Level::Problem,
                format!("A kernel protection is switched off: {}", s.0),
                format!("{}. Rocky has this on by itself, so a program or a settings file switched it off.", s.2),
            )
            .saw(format!("{} = {v} (Rocky: {})", s.0, s.1))
            .fix(
                "Switch it on now",
                "Lasts until the next restart. A program that needs it off may stop working.",
                Job::KernelSwitch { key: s.0.into() },
            )
            .hand(
                "Find the file that switches it off, so you can decide about it:",
                format!("grep -rn '{}' /etc/sysctl.conf /etc/sysctl.d /usr/lib/sysctl.d /run/sysctl.d", s.0),
            )
        })
        .collect())
}

pub fn crypto(c: &Ctx) -> Answer {
    let t =
        c.h.text(&["update-crypto-policies", "--show"])
            .or_else(|| c.h.read("/etc/crypto-policies/config"))
            .ok_or(Skip::Unknown("The encryption rules can't be read".into()))?;
    let p = t.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
    if !p.split(':').any(|w| matches!(w, "LEGACY" | "SHA1")) {
        return if p.is_empty() { Err(Skip::Unknown("No encryption rules are set".into())) } else { Ok(vec![]) };
    }
    Ok(vec![Finding::new(
        "weak-crypto",
        Level::Problem,
        "This PC accepts old, breakable encryption",
        "Someone once allowed it, usually to reach an old device or website. It counts for every connection this PC makes.",
    )
    .saw(format!("crypto policy: {p}"))
    .fix(
        "Go back to Rocky's normal rules",
        "Connections to very old devices may stop working. Programs notice after they start again.",
        Job::StrongCrypto,
    )])
}

pub fn disk(c: &Ctx) -> Answer {
    let t = c.h.text(&["lsblk", "-J", "-s", "-o", "NAME,TYPE,MOUNTPOINTS"]).ok_or(Skip::Unknown("lsblk didn't answer".into()))?;
    let v: Value = serde_json::from_str(&t).map_err(|_| Skip::Unknown("lsblk gave an answer that can't be read".into()))?;
    fn sealed(d: &Value) -> bool {
        d["type"] == "crypt" || d["children"].as_array().is_some_and(|c| c.iter().any(sealed))
    }
    let all = v["blockdevices"].as_array().cloned().unwrap_or_default();
    let at = |m: &str| all.iter().find(|d| d["mountpoints"].as_array().is_some_and(|x| x.iter().any(|p| p == m)));
    let Some(d) = at("/home").or_else(|| at("/var/home")).or_else(|| at("/")) else {
        return Err(Skip::Unknown("Shield couldn't see which drive holds your files".into()));
    };
    if sealed(d) {
        return Ok(vec![]);
    }
    Ok(vec![Finding::new("drive-open", Level::Note, "Your files aren't encrypted", "Whoever takes this PC or its drive can read everything on it, without your password. That matters most for a laptop. Encryption is chosen when Linux is installed: tick \u{201c}Encrypt my data\u{201d} next time. Changing it on a PC in use is possible but risks every file, so Shield doesn't show how.")
        .saw(format!("{} holds your files and isn't under a crypt device", d["name"].as_str().unwrap_or("?")))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testing::*;
    use crate::host::Fake;
    use crate::Risk;

    #[test]
    fn selinux_now_and_next_time() {
        let pc = |now: &str, set: &str| {
            Fake::new().cmd("getenforce", 0, now).file("/etc/selinux/config", &format!("# SELINUX= can be\nSELINUX={set}\nSELINUXTYPE=targeted\n"))
        };
        assert!(go(selinux, &pc("Enforcing\n", "enforcing")).is_empty());
        assert_eq!(go(selinux, &pc("Enforcing\n", "disabled"))[0].id, "selinux-next");
        let f = &go(selinux, &pc("Permissive\n", "enforcing"))[0];
        assert!(f.by_hand.is_empty() && f.fixes.len() == 1);
        assert!(go(selinux, &pc("Disabled\n", "disabled"))[0].fixes.is_empty());
    }

    #[test]
    fn secure_boot_warns_nvidia_owners() {
        let pc = |t: &str| Fake::new().file("/sys/firmware/efi/x", "").cmd("mokutil --sb-state", 0, t);
        assert!(go(secure_boot, &pc("SecureBoot enabled\n")).is_empty());
        let f = &go(secure_boot, &pc("SecureBoot disabled\n").file("/proc/driver/nvidia/version", "x"))[0];
        assert!(f.what.contains("black") && f.by_hand.iter().any(|h| h.risk == Risk::Extreme));
        assert!(matches!(skipped(secure_boot, &pc("EFI variables are not supported\n")), Skip::Unknown(_)));
        assert!(matches!(skipped(secure_boot, &Fake::new()), Skip::Absent(_)));
    }

    #[test]
    fn processor_words() {
        let pc = |t: &str| Fake::new().file(&format!("{BUGS}/meltdown"), "Mitigation: PTI\n").file(&format!("{BUGS}/retbleed"), t);
        assert!(go(processor, &pc("Not affected\n")).is_empty());
        assert_eq!(go(processor, &pc("Vulnerable: no microcode\n"))[0].title, "1 weakness of the processor isn't covered");
        assert_eq!(go(processor, &pc("Mitigation: IBRS; BHI: Vulnerable\n"))[0].evidence.len(), 1);
        assert_eq!(go(processor, &pc("Vulnerable\n").file("/proc/cmdline", "root=x mitigations=off quiet"))[0].id, "mitigations-off");
    }

    #[test]
    fn firmware_answers() {
        const Q: &str = "fwupdmgr get-updates --json --no-metadata-check --no-unreported-check";
        let one = r#"{"Devices":[{"Name":"System Firmware","Version":"1.1","Releases":[{"Version":"1.2","Urgency":"high"}]}]}"#;
        assert_eq!(go(firmware, &Fake::new().cmd(Q, 0, one))[0].evidence, ["System Firmware: 1.1 to 1.2 (high)"]);
        assert!(go(firmware, &Fake::new().cmd(Q, 2, r#"{"Error":{"Message":"No updatable devices"}}"#)).is_empty());
        assert!(matches!(skipped(firmware, &Fake::new().cmd(Q, 1, "")), Skip::Unknown(_)));
    }

    #[test]
    fn kernel_switches() {
        let f = go(switches, &Fake::new().file("/proc/sys/kernel/randomize_va_space", "0\n").file("/proc/sys/kernel/kptr_restrict", "2\n"));
        assert_eq!((f.len(), f[0].id.as_str()), (1, "switch-kernel-randomize-va-space"));
    }

    #[test]
    fn crypto_rules() {
        let pc = |t: &str| Fake::new().cmd("update-crypto-policies --show", 0, t);
        assert!(go(crypto, &pc("DEFAULT\n")).is_empty() && go(crypto, &pc("FUTURE\n")).is_empty() && go(crypto, &pc("DEFAULT:NO-SHA1\n")).is_empty());
        assert_eq!(go(crypto, &pc("LEGACY\n")).len(), 1);
        assert_eq!(go(crypto, &pc("DEFAULT:SHA1\n")).len(), 1);
    }

    #[test]
    fn encrypted_or_not() {
        const Q: &str = "lsblk -J -s -o NAME,TYPE,MOUNTPOINTS";
        let open = r#"{"blockdevices":[{"name":"rl-home","type":"lvm","mountpoints":["/home"],"children":[{"name":"sda3","type":"part","mountpoints":[null]}]},{"name":"rl-root","type":"lvm","mountpoints":["/"]}]}"#;
        assert_eq!(go(disk, &Fake::new().cmd(Q, 0, open)).len(), 1);
        assert!(go(disk, &Fake::new().cmd(Q, 0, &open.replace(r#""type":"part""#, r#""type":"crypt""#))).is_empty());
        assert!(matches!(skipped(disk, &Fake::new().cmd(Q, 0, r#"{"blockdevices":[]}"#)), Skip::Unknown(_)));
    }
}

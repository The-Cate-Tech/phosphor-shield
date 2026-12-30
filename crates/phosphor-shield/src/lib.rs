// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! What the window and the terminal share.

pub mod bus;
pub mod connector;
pub mod demo;
pub mod history;
pub mod report;
pub mod runner;
pub mod selftest;
pub mod settings;
pub mod text;

/// Start Shield's window beside this program, if there is a desktop and it's installed.
/// If it's already open, this brings it to the front.
pub fn open_window() -> Option<std::process::Child> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let mut c = std::process::Command::new(window()?);
    // Its own group: when the program that asked is stopped, the window stays.
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn().ok()
}

/// The window's program, when there is a desktop to show it on.
pub fn window() -> Option<std::path::PathBuf> {
    ["WAYLAND_DISPLAY", "DISPLAY"].iter().find(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()))?;
    let beside = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("phosphor-shield-window")));
    [Some("/usr/libexec/phosphor-shield-window".into()), beside].into_iter().flatten().find(|p: &std::path::PathBuf| p.exists())
}

pub const APP_ID: &str = "io.github.the_cate_tech.PhosphorShield";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BYLINE: &str = "By Dennis Godowsky, a.k.a. Cate-Tech";
pub const HOME_PAGE: &str = "https://github.com/The-Cate-Tech/phosphor-shield";

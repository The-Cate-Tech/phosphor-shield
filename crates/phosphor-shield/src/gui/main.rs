// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! The window. Everything it shows comes from the same engine as the terminal; it
//! never runs as root, and asks before every single change.

mod detail;
mod dialogs;
mod theme;
mod window;

use adw::prelude::*;
use gtk::{gio, glib};
use phosphor_shield::APP_ID;
use std::cell::RefCell;
use std::rc::Rc;

thread_local! {
    /// The one window, for work that comes back from another thread.
    pub static WINDOW: RefCell<Option<Rc<window::Window>>> = const { RefCell::new(None) };
}

/// Do something with the window, from any thread.
pub fn with_window(f: impl FnOnce(&Rc<window::Window>) + Send + 'static) {
    glib::idle_add_once(move || {
        let w = WINDOW.with(|w| w.borrow().clone());
        if let Some(w) = w {
            f(&w);
        }
    });
}

/// Slow work off the window's thread, the result back on it.
pub fn work<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(T) + 'static) {
    glib::spawn_future_local(async move {
        match gio::spawn_blocking(job).await {
            Ok(v) => done(v),
            // A mistake of Shield's own must not leave the window stuck on "working".
            Err(_) => with_window(|w| {
                w.unstick();
                w.say("Something went wrong inside Shield. Please report it, and scan again.");
            }),
        }
    });
}

fn main() -> glib::ExitCode {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("Shield's window doesn't run as root, and doesn't need to. Start it as yourself; it asks for permission when a fix needs it.\nFor a scan as root: phosphor-shield scan");
        return glib::ExitCode::from(2);
    }
    // Window class = app ID, so the window, launcher and icon match.
    glib::set_prgname(Some(APP_ID));
    glib::set_application_name("Phosphor Shield");
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_startup(|_| gtk::Window::set_default_icon_name(APP_ID));
    app.connect_activate(|a| {
        let have = WINDOW.with(|w| w.borrow().clone());
        let w = have.unwrap_or_else(|| {
            let w = window::Window::new(a);
            WINDOW.with(|x| *x.borrow_mut() = Some(w.clone()));
            w
        });
        w.relink();
        w.win.present();
    });
    // Closing the bus removes its socket.
    app.connect_shutdown(|_| {
        let w = WINDOW.with(|w| w.borrow_mut().take());
        if let Some(w) = w {
            w.bus.borrow_mut().take();
        }
    });
    app.run_with_args::<&str>(&[])
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! History, the report, Settings, and the small print.

use crate::theme::LOOKS;
use crate::window::{text, Window};
use crate::work;
use adw::prelude::*;
use gtk::{gio, glib};
use phosphor_shield::history::{changes, History};
use phosphor_shield::settings::write;
use phosphor_shield::text::{tame, when};
use phosphor_shield::{demo, report as rep, runner, APP_ID, BYLINE, HOME_PAGE, VERSION};
use shield_checks::jobs::quoted;
use shield_checks::{watchlist, Real};
use std::cell::Cell;
use std::process::Command;
use std::rc::Rc;

/// A dialog with a header bar; returns the box to fill.
fn sheet(title: &str, width: i32) -> (adw::Dialog, gtk::Box) {
    let inside = gtk::Box::new(gtk::Orientation::Vertical, 14);
    for f in [gtk::Box::set_margin_start, gtk::Box::set_margin_end, gtk::Box::set_margin_bottom] {
        f(&inside, 20);
    }
    let v = adw::ToolbarView::new();
    v.add_top_bar(&adw::HeaderBar::new());
    v.set_content(Some(
        &gtk::ScrolledWindow::builder().child(&inside).hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).build(),
    ));
    (adw::Dialog::builder().title(title).child(&v).content_width(width).build(), inside)
}

fn rows() -> gtk::ListBox {
    let l = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    l.add_css_class("boxed-list");
    l
}

fn row(title: &str, sub: &str) -> adw::ActionRow {
    adw::ActionRow::builder().title(glib::markup_escape_text(title)).subtitle(glib::markup_escape_text(sub)).build()
}

/// What Shield looks for beyond ordinary updates, and how fresh that list is.
pub fn known(w: &Rc<Window>) {
    let l = watchlist::list();
    let (d, b) = sheet("Known holes Shield looks for", 620);
    b.append(&text(
        &format!("Last looked over on {}. New ones arrive with updates of Shield. Only the ones this PC really has show up in a scan.", l.date),
        "",
    ));
    let r = rows();
    for x in &l.rules {
        r.append(&row(&x.title, &format!("{}. Added {}", x.cves.join(", "), x.added)));
    }
    b.append(&r);
    b.append(&text("HIDDEN PARTS IN APPS", "section"));
    let r = rows();
    for c in &l.components {
        r.append(&row(&c.title.replace(" here still has", " had"), &format!("{}. Added {}", c.app, c.added)));
    }
    b.append(&r);
    b.append(&text("Every other hole that Rocky has fixed is covered by the check for security updates.", "caption dim-label"));
    d.present(Some(&w.win));
}

pub fn history(w: &Rc<Window>) {
    let (d, b) = sheet("History and undo", 620);
    b.append(&text("CHANGES SHIELD MADE", "section"));
    let all = if demo::on() { vec![] } else { changes() };
    if all.is_empty() {
        b.append(&text("None yet. Every fix you agree to is written down here.", "dim-label"));
    } else {
        let l = rows();
        for (r, can) in all.iter().take(60) {
            let note = match (&r.undoes, r.worked) {
                (Some(u), _) => format!(", took back {u}"),
                (_, false) => ", reported an error".into(),
                _ => String::new(),
            };
            let x = row(&tame(&r.command), &format!("{}, {}{note}", r.id, when(r.time)));
            if *can {
                let u = gtk::Button::builder().label("Take back\u{2026}").valign(gtk::Align::Center).build();
                let (w1, id, d1) = (w.clone(), r.id.clone(), d.clone());
                u.connect_clicked(move |_| {
                    d1.close();
                    undo(&w1, &id);
                });
                x.add_suffix(&u);
            }
            l.append(&x);
        }
        b.append(&l);
    }
    b.append(&text("WHAT WAS FOUND", "section"));
    let h = History::open();
    if h.events.is_empty() || demo::on() {
        b.append(&text("Nothing yet.", "dim-label"));
    } else {
        let l = rows();
        for e in h.events.iter().rev().take(100) {
            let t = match (e.kind.as_str(), &e.fix, e.worked) {
                ("found", ..) => "Found".to_string(),
                ("gone", ..) => "Gone".to_string(),
                (_, Some(r), Some(true)) => format!("Fixed: {r}"),
                (_, Some(r), None) => format!("Tried, result not seen yet: {r}"),
                (_, Some(r), _) => format!("Tried, didn't solve it: {r}"),
                _ => String::new(),
            };
            l.append(&row(&tame(&e.title), &format!("{t}, {}", when(e.time))));
        }
        b.append(&l);
    }
    b.append(&text("Kept only on this PC.", "caption dim-label"));
    d.set_content_height(620);
    d.present(Some(&w.win));
}

pub fn undo(w: &Rc<Window>, id: &str) {
    let Some((r, _)) = changes().into_iter().find(|c| c.0.id == id && c.1) else {
        w.say("That can't be taken back any more.");
        return;
    };
    let steps = r.undo().unwrap_or_default();
    let sudo = if r.id.starts_with('S') { "sudo " } else { "" };
    let mut lines: Vec<String> = steps.iter().take(5).map(|s| format!("{sudo}{}", quoted(s))).collect();
    if steps.len() > 5 {
        lines.push(format!("and {} more like it", steps.len() - 5));
    }
    let d = adw::AlertDialog::new(
        Some("Take this back?"),
        Some(&format!("{}\n\nShield made this change on {}. To take it back, it runs:", tame(&r.command), when(r.time))),
    );
    d.set_extra_child(Some(&text(&lines.iter().map(|l| tame(l)).collect::<Vec<_>>().join("\n"), "code block command")));
    d.add_response("cancel", "Cancel");
    d.add_response("go", "Take it back");
    d.set_response_appearance("go", adw::ResponseAppearance::Suggested);
    d.set_close_response("cancel");
    let (w1, id) = (w.clone(), id.to_string());
    d.connect_response(Some("go"), move |_, _| {
        if w1.busy.get() {
            return;
        }
        w1.set_busy(true);
        w1.changing.set(true);
        let (w2, id) = (w1.clone(), id.clone());
        work(
            move || runner::undo(&id, false),
            move |r| {
                w2.set_busy(false);
                match r {
                    Ok(d) if d.worked => {
                        w2.start(false);
                        w2.say("Taken back. Looking again.");
                    }
                    Ok(d) => w2.say(&format!("That reported an error: {}", d.output.lines().last().unwrap_or(""))),
                    Err(e) => w2.say(&e),
                }
            },
        );
    });
    d.present(Some(&w.win));
}

pub fn report(w: &Rc<Window>) {
    if w.scan.borrow().checks.is_empty() {
        w.say("Scan first, then there's something to report.");
        return;
    }
    let (d, b) = sheet("Report for asking for help", 720);
    b.append(&text(
        "This says where this PC is weak, so share it only with people you trust, not in public. Shield took out the names, addresses and serial numbers it knows of, and never sends it anywhere.",
        "",
    ));
    let who = gtk::DropDown::from_strings(&["For a person or a forum", "For an AI assistant"]);
    who.set_halign(gtk::Align::Start);
    b.append(&who);
    let view = gtk::TextView::builder()
        .editable(false)
        .cursor_visible(false)
        .wrap_mode(gtk::WrapMode::WordChar)
        .top_margin(10)
        .bottom_margin(10)
        .left_margin(12)
        .right_margin(12)
        .build();
    view.add_css_class("code");
    let s = gtk::ScrolledWindow::builder().child(&view).height_request(360).vexpand(true).build();
    s.add_css_class("block");
    b.append(&s);
    let fill = {
        let (w, view) = (w.clone(), view.clone());
        move |ai: bool| {
            let (scan, view) = (w.scan.borrow().clone(), view.clone());
            work(
                move || if demo::on() { rep::write(&demo::pc(), &scan, ai) } else { rep::write(&Real, &scan, ai) },
                move |t| view.buffer().set_text(&t),
            );
        }
    };
    fill(false);
    who.connect_selected_notify(move |x| fill(x.selected() == 1));
    let shown = move || {
        let b = view.buffer();
        b.text(&b.start_iter(), &b.end_iter(), false).to_string()
    };
    let bar = gtk::Box::builder().spacing(8).halign(gtk::Align::End).build();
    let save = gtk::Button::with_label("Save\u{2026}");
    let copy = gtk::Button::with_label("Copy");
    copy.add_css_class("suggested-action");
    bar.append(&save);
    bar.append(&copy);
    b.append(&bar);
    let (w1, get) = (w.clone(), shown.clone());
    copy.connect_clicked(move |_| w1.copy(&get()));
    let w1 = w.clone();
    save.connect_clicked(move |_| {
        let f = gtk::FileDialog::builder().title("Save the report").initial_name(rep::file_name()).build();
        if let Some(docs) = glib::user_special_dir(glib::UserDirectory::Documents) {
            f.set_initial_folder(Some(&gio::File::for_path(docs)));
        }
        let (w2, t) = (w1.clone(), shown());
        f.save(Some(&w1.win), gio::Cancellable::NONE, move |r| {
            let Some(p) = r.ok().and_then(|f| f.path()) else { return };
            match write(&p, &t) {
                Ok(()) => w2.say(&format!("Saved as {}", p.display())),
                Err(e) => w2.say(&format!("It couldn't be saved: {e}")),
            }
        });
    });
    d.present(Some(&w.win));
}

pub fn settings(w: &Rc<Window>) {
    let (d, b) = sheet("Settings", 540);
    let l = rows();
    let names: Vec<&str> = LOOKS.iter().map(|l| l.1).collect();
    let look = adw::ComboRow::builder().title("Look").model(&gtk::StringList::new(&names)).build();
    look.set_selected(LOOKS.iter().position(|l| l.0 == w.settings.borrow().look).unwrap_or(0) as u32);
    let w1 = w.clone();
    look.connect_selected_notify(move |r| {
        let id = LOOKS[(r.selected() as usize).min(3)].0;
        w1.settings.borrow_mut().look = id.into();
        w1.settings.borrow().save();
        w1.themer.apply(id);
    });
    l.append(&look);
    let kept = w.settings.borrow().kept.len();
    let again = adw::ActionRow::builder()
        .title("Findings you said are fine")
        .subtitle(if kept == 0 { "None".to_string() } else { format!("{kept} hidden from the list") })
        .build();
    let show = gtk::Button::builder().label("Show them again").valign(gtk::Align::Center).sensitive(kept > 0).build();
    let (w1, r1) = (w.clone(), again.clone());
    show.connect_clicked(move |b| {
        w1.settings.borrow_mut().kept.clear();
        w1.settings.borrow().save();
        b.set_sensitive(false);
        r1.set_subtitle("None. They show up in the next scan");
    });
    again.add_suffix(&show);
    l.append(&again);
    let link = adw::SwitchRow::builder()
        .title("Phosphor Link")
        .subtitle("Lets Phosphor Local AI scan, read what Shield found without your names and addresses, and ask for one of Shield's fixes. Nothing runs until you agree here, every time.")
        .active(w.settings.borrow().bus)
        .build();
    let w1 = w.clone();
    link.connect_active_notify(move |r| {
        if r.is_active() == w1.settings.borrow().bus {
            return;
        }
        let on = r.is_active();
        match w1.link(on) {
            Ok(()) => {
                w1.settings.borrow_mut().bus = on;
                w1.settings.borrow().save();
            }
            Err(e) => {
                w1.say(&e);
                r.set_active(false);
            }
        }
    });
    l.append(&link);
    b.append(&l);
    b.append(&text("No telemetry, no account, no crash reports. Scans, history and settings stay in your home folder.", "caption dim-label"));
    d.present(Some(&w.win));
}

pub fn keys(w: &Rc<Window>) {
    let (d, b) = sheet("Keyboard shortcuts", 420);
    let l = rows();
    for (k, t) in [
        ("Ctrl+R", "Scan"),
        ("Ctrl+D", "Look deeper"),
        ("Ctrl+H", "History and undo"),
        ("Ctrl+E", "Report for asking for help"),
        ("Ctrl+,", "Settings"),
        ("Up and Down", "Move through the list"),
        ("Ctrl+Q", "Close"),
    ] {
        let r = row(t, "");
        r.add_suffix(&text(k, "dim-label code"));
        l.append(&r);
    }
    b.append(&l);
    d.present(Some(&w.win));
}

pub fn about(w: &Rc<Window>) {
    adw::AboutDialog::builder()
        .application_name("Phosphor Shield")
        .application_icon(APP_ID)
        .developer_name(BYLINE)
        .version(VERSION)
        .comments("Checks how safe your PC is, says what to do in plain English, and shows the exact command before anything runs. No telemetry, no account.")
        .website(HOME_PAGE)
        .issue_url(format!("{HOME_PAGE}/issues"))
        .copyright("\u{a9} 2026 Dennis Walter Godowsky")
        .license_type(gtk::License::Gpl30)
        .build()
        .present(Some(&w.win));
}

/// The suite's rule: the button agrees with GNOME Software, because both ask the Phosphor
/// repository. It installs nothing and needs no password.
pub fn update_button(b: &gtk::Button) {
    let ready = Rc::new(Cell::new(false));
    b.connect_clicked(move |b| {
        if ready.get() {
            if !open_software() {
                b.set_label("In a terminal: sudo dnf upgrade phosphor-shield");
            }
            return;
        }
        b.set_sensitive(false);
        b.set_label("Asking the Phosphor repository\u{2026}");
        let (b, ready) = (b.clone(), ready.clone());
        work(check_updates, move |r| {
            b.set_sensitive(true);
            match r {
                Ok(None) => b.set_label(&format!("Phosphor Shield {VERSION}: the newest")),
                Ok(Some(v)) => {
                    b.set_label(&format!("{v} is ready. Open Software"));
                    ready.set(true);
                }
                Err(e) => b.set_label(&format!("Phosphor Shield {VERSION}: {e}")),
            }
        });
    });
}

/// The suite's rule for update checks (SOFTWARE-MANAGERS.md in The-Cate-Tech/phosphor-packages).
/// PackageKit is the service behind GNOME Software and KDE Discover: it holds the repository's
/// key, so an ordinary account gets a real answer from it. `pkcon -p get-updates` exits with 5
/// when nothing is waiting and lists "Kind  name-version-release.arch (repository)" otherwise.
/// `None`: it couldn't be asked, so dnf gets the question.
fn read_packagekit(pkg: &str, code: Option<i32>, out: &str) -> Option<Option<String>> {
    match code {
        Some(5) => Some(None),
        Some(0) => Some(out.split_whitespace().find_map(|t| {
            let v = t.strip_prefix(pkg)?.strip_prefix('-')?;
            if !v.starts_with(|c: char| c.is_ascii_digit()) {
                return None;
            }
            let v = v.rsplit(':').next().unwrap_or(v);
            Some(v.split('-').next().unwrap_or(v).to_string())
        })),
        _ => None,
    }
}

fn packagekit_update(pkg: &str) -> Option<Option<String>> {
    let o = std::process::Command::new("pkcon").args(["-p", "get-updates"]).env("LC_ALL", "C").stdin(std::process::Stdio::null()).output().ok()?;
    read_packagekit(pkg, o.status.code(), &String::from_utf8_lossy(&o.stdout))
}

/// dnf run by an ordinary account skips a signed repository whose key isn't in that account's
/// cache, and still exits with 0. That must never read as "the newest".
fn dnf_skipped(err: &str) -> bool {
    err.contains("GPG") || err.contains("Ignoring repositories")
}

/// The software manager's updates page: Discover on KDE, GNOME Software elsewhere, whichever
/// of the two is installed.
fn open_software() -> bool {
    let gnome: (&str, &[&str]) = ("gnome-software", &["--mode=updates"]);
    let kde: (&str, &[&str]) = ("plasma-discover", &["--mode", "update"]);
    let on_kde = std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| d.to_uppercase().contains("KDE"));
    let order = if on_kde { [kde, gnome] } else { [gnome, kde] };
    order.iter().any(|(app, args)| std::process::Command::new(app).args(*args).spawn().is_ok())
}

fn check_updates() -> Result<Option<String>, String> {
    if !Command::new("rpm").args(["-q", "phosphor-shield"]).output().is_ok_and(|o| o.status.success()) {
        return Err("not installed from the Phosphor repository".into());
    }
    if let Some(answer) = packagekit_update("phosphor-shield") {
        return Ok(answer);
    }
    let run = |more: &[&str]| {
        Command::new("dnf").args(["-q", "--assumeno", "check-update", "--refresh"]).env("LC_ALL", "C").args(more).arg("phosphor-shield").output()
    };
    let mut o = run(&["--disablerepo=*", "--enablerepo=phosphor"]).map_err(|e| format!("dnf didn't start: {e}"))?;
    if !matches!(o.status.code(), Some(0 | 100)) {
        o = run(&[]).map_err(|e| format!("dnf didn't start: {e}"))?;
    }
    if dnf_skipped(&String::from_utf8_lossy(&o.stderr)) {
        return Err("couldn\u{2019}t check from this account. Your software app shows any update".into());
    }
    match o.status.code() {
        Some(0) => Ok(None),
        Some(100) => {
            let t = String::from_utf8_lossy(&o.stdout);
            let v = t.lines().find(|l| l.starts_with("phosphor-shield")).and_then(|l| l.split_whitespace().nth(1)).unwrap_or("A newer version");
            Ok(Some(v.split('-').next().unwrap_or(v).into()))
        }
        _ => Err("dnf couldn't look".into()),
    }
}

#[cfg(test)]
mod update_check_tests {
    use super::{dnf_skipped, read_packagekit};

    #[test]
    fn packagekits_answers_are_understood() {
        let pk = |code, out| read_packagekit("phosphor-shield", code, out);
        assert_eq!(pk(Some(5), "There are no updates available at this time.\n"), Some(None));
        assert_eq!(pk(Some(0), "Results:\nAvailable    phosphor-shield-0.9.1-1.el10.x86_64 (phosphor)\n"), Some(Some("0.9.1".into())));
        assert_eq!(pk(Some(0), "Available phosphor-shield-1:0.9.2-3.el10.x86_64 (phosphor)"), Some(Some("0.9.2".into())));
        // Other packages' updates, and one that only starts with our name, aren't ours.
        assert_eq!(pk(Some(0), "Security bash-5.2-1.el10.x86_64 (baseos)\nAvailable phosphor-shield-extras-1.0-1.noarch (x)\n"), Some(None));
        // PackageKit not running: dnf gets the question.
        assert_eq!(pk(Some(7), ""), None);
        assert_eq!(pk(None, ""), None);
    }

    #[test]
    fn a_repository_dnf_skipped_is_never_the_newest() {
        assert!(dnf_skipped("Importing GPG key 0xA53D7305:\n From : /etc/pki/rpm-gpg/RPM-GPG-KEY-phosphor\n"));
        assert!(dnf_skipped("Ignoring repositories: phosphor"));
        assert!(!dnf_skipped(""));
    }
}

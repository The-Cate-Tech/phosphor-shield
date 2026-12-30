// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! The right-hand side: one finding, explained, with its fixes.

use crate::window::{dot, level, text, Window};
use crate::work;
use adw::prelude::*;
use gtk::glib;
use phosphor_shield::history::{changes, History};
use phosphor_shield::text::tame;
use phosphor_shield::{bus, connector, demo, runner};
use serde_json::{json, Value};
use shield_checks::{ByHand, Finding, Fix, Level, Options, Outcome, Real, Risk, Scan, CHECKS};
use std::cell::Cell;
use std::rc::Rc;

fn column() -> (adw::Clamp, gtk::Box) {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 16);
    for m in [gtk::Box::set_margin_start, gtk::Box::set_margin_end, gtk::Box::set_margin_top] {
        m(&b, 22);
    }
    b.set_margin_bottom(30);
    (adw::Clamp::builder().maximum_size(760).child(&b).build(), b)
}

fn block(s: &str, class: &str) -> gtk::Label {
    let l = text(s, &format!("code block {class}"));
    l.set_selectable(true);
    // Selecting everything on focus looks like a mistake.
    l.set_focus_on_click(false);
    l
}

fn button(label: &str, class: &str, f: impl Fn(&gtk::Button) + 'static) -> gtk::Button {
    let b = gtk::Button::with_label(label);
    if !class.is_empty() {
        b.add_css_class(class);
    }
    b.connect_clicked(f);
    b
}

/// Buttons side by side that go to the next line when there's no room.
fn buttons(all: &[&gtk::Button]) -> gtk::FlowBox {
    let f = gtk::FlowBox::builder().selection_mode(gtk::SelectionMode::None).column_spacing(8).row_spacing(8).max_children_per_line(4).build();
    for b in all {
        b.set_halign(gtk::Align::Start);
        f.insert(*b, -1);
        if let Some(c) = b.parent() {
            c.set_focusable(false);
        }
    }
    f
}

/// Hears how it ended: declined, or run and with what result.
pub type Then = Box<dyn FnOnce(Value)>;

pub fn finding(w: &Rc<Window>, f: &Finding) -> gtk::Widget {
    w.cards.borrow_mut().clear();
    let (page, b) = column();
    let (class, word) = level(f.level);
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 9);
    top.append(&dot(class));
    let word = text(word, &format!("level {class}"));
    word.set_wrap(false);
    top.append(&word);
    b.append(&top);
    let t = text(&tame(&f.title), "title-2");
    t.set_selectable(false);
    b.append(&t);
    b.append(&text(&tame(&f.what), ""));
    if let Some(r) = (!demo::on()).then(|| History::open().recall(&f.id)).flatten() {
        b.append(&text(&r, "before"));
    }
    if !f.evidence.is_empty() {
        let lines = f.evidence.iter().map(|e| tame(e)).collect::<Vec<_>>().join("\n");
        let e = gtk::Expander::builder().label("What Shield saw").expanded(false).child(&{
            let l = block(&lines, "");
            l.set_margin_top(8);
            l
        });
        b.append(&e.build());
    }
    for x in &f.fixes {
        b.append(&fix(w, f, x));
    }
    let calm: Vec<&ByHand> = f.by_hand.iter().filter(|h| h.risk != Risk::Extreme).collect();
    if !calm.is_empty() {
        let card = gtk::Box::new(gtk::Orientation::Vertical, 10);
        card.add_css_class("sheet");
        card.append(&text(if f.fixes.is_empty() { "WHAT YOU CAN DO" } else { "OR YOURSELF" }, "section"));
        for h in calm {
            card.append(&text(&h.why, ""));
            if h.risk == Risk::Careful {
                card.append(&text("This changes something. Read it before you run it.", "caption poor"));
            }
            card.append(&command(w, &h.command, "command"));
            if !h.undo.is_empty() {
                card.append(&text(&format!("To take it back: {}", h.undo), "caption dim-label"));
            }
        }
        card.append(&text("Paste a command in a terminal and press Enter. Shield doesn't run these itself.", "caption dim-label"));
        b.append(&card);
    }
    f.by_hand.iter().filter(|h| h.risk == Risk::Extreme).for_each(|h| b.append(&extreme(w, h)));
    if f.level != Level::Serious {
        let (w1, f1) = (w.clone(), f.clone());
        let keep = button("That's fine, don't show it again", "flat", move |_| w1.keep(&f1));
        keep.set_halign(gtk::Align::Start);
        b.append(&keep);
    }
    page.upcast()
}

fn command(w: &Rc<Window>, line: &str, class: &str) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let c = block(&tame(line), class);
    c.set_hexpand(true);
    row.append(&c);
    let (win, cmd) = (w.clone(), line.to_string());
    let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text("Copy this command").valign(gtk::Align::Center).build();
    copy.add_css_class("flat");
    copy.connect_clicked(move |_| win.copy(&cmd));
    row.append(&copy);
    row
}

/// A step that can lock someone out, stop the PC from starting or lose data. The warning
/// comes first and the command only after both boxes are ticked. Shield never runs it (D14).
fn extreme(w: &Rc<Window>, h: &ByHand) -> gtk::Widget {
    let card = gtk::Box::new(gtk::Orientation::Vertical, 12);
    card.add_css_class("danger");
    let head = gtk::Box::new(gtk::Orientation::Horizontal, 14);
    let sign = gtk::Image::builder().icon_name("dialog-warning-symbolic").pixel_size(44).valign(gtk::Align::Start).build();
    head.append(&sign);
    let words = gtk::Box::new(gtk::Orientation::Vertical, 2);
    words.append(&text("STOP. CHECK THIS ONLINE FIRST.", "shout"));
    words.append(&text("The next step can do real damage.", ""));
    head.append(&words);
    card.append(&head);
    card.append(&text("WHAT CAN GO WRONG", "section"));
    card.append(&text(&h.danger, ""));
    card.append(&text("THE WAY BACK", "section"));
    card.append(&text(&h.undo, ""));
    card.append(&text("READ THIS BEFORE YOU DO IT", "section"));
    card.append(&text("If these pages say something else, trust them over Shield. They open in your browser.", "caption dim-label"));
    for u in &h.read {
        let (w1, u1) = (w.clone(), u.clone());
        let b = button(u.trim_start_matches("https://").trim_end_matches('/'), "flat", move |_| {
            let w2 = w1.clone();
            gtk::UriLauncher::new(&u1).launch(Some(&w1.win), gtk::gio::Cancellable::NONE, move |r| {
                if r.is_err() {
                    w2.say("No browser could be opened.");
                }
            });
        });
        b.set_halign(gtk::Align::Start);
        if let Some(l) = b.child().and_downcast::<gtk::Label>() {
            l.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        }
        b.set_tooltip_text(Some(u));
        card.append(&b);
    }
    let read = gtk::CheckButton::with_label("I read about it online, and it fits my PC");
    let safe = gtk::CheckButton::with_label("My important files are copied somewhere else");
    card.append(&read);
    card.append(&safe);
    let hidden = gtk::Box::new(gtk::Orientation::Vertical, 10);
    hidden.append(&text(&h.why, ""));
    hidden.append(&command(w, &h.command, ""));
    let r = gtk::Revealer::builder().child(&hidden).build();
    card.append(&r);
    for (a, b) in [(&read, &safe), (&safe, &read)] {
        let (r, b) = (r.clone(), b.clone());
        a.connect_toggled(move |a| r.set_reveal_child(a.is_active() && b.is_active()));
    }
    card.upcast()
}

fn fix(w: &Rc<Window>, f: &Finding, x: &Fix) -> gtk::Widget {
    let card = gtk::Box::new(gtk::Orientation::Vertical, 12);
    card.add_css_class("sheet");
    card.append(&text("SHIELD CAN DO THIS FOR YOU", "section"));
    card.append(&text(&x.title, "title-4"));
    card.append(&text(&tame(&x.changes), ""));
    card.append(&block(&tame(&x.job.line()), "command"));

    let g = gtk::Grid::builder().column_spacing(16).row_spacing(5).build();
    let mut parts = x.job.parts();
    if x.job.needs_root() {
        parts.insert(0, ("sudo".into(), "as administrator".into()));
    }
    for (i, (word, about)) in parts.iter().enumerate() {
        let a = text(&tame(word), "code word");
        a.set_valign(gtk::Align::Start);
        a.set_max_width_chars(26);
        g.attach(&a, 0, i as i32, 1, 1);
        let t = text(about, "dim-label");
        t.set_hexpand(true);
        g.attach(&t, 1, i as i32, 1, 1);
    }
    card.append(
        &gtk::Expander::builder()
            .label("What each word means")
            .child(&{
                g.set_margin_top(8);
                g
            })
            .build(),
    );
    let mut small = x.job.undo_text().unwrap_or(x.job.lasting_text()).to_string();
    if let Some(t) = x.job.takes() {
        small = format!("{small} {t}");
    }
    card.append(&text(&small, "caption dim-label"));

    let result = gtk::Box::new(gtk::Orientation::Vertical, 10);
    result.set_visible(false);
    let (w1, f1, x1, r1) = (w.clone(), f.clone(), x.clone(), result.clone());
    let go = button("Do it\u{2026}", "suggested-action", move |b| ask(&w1, &f1, &x1, b, &r1, None));
    w.cards.borrow_mut().push((go.clone(), result.clone()));
    let (w2, line) = (w.clone(), x.job.line());
    let copy = button("Copy command", "", move |_| w2.copy(&line));
    let (w3, id) = (w.clone(), f.id.clone());
    let term = button("Open in a terminal", "", move |_| w3.terminal(&id));
    term.set_tooltip_text(Some("Shows this explanation there, so you can run the command yourself"));
    card.append(&buttons(&[&go, &copy, &term]));
    card.append(&result);
    card.upcast()
}

pub fn ask(w: &Rc<Window>, f: &Finding, x: &Fix, b: &gtk::Button, result: &gtk::Box, then: Option<Then>) {
    if w.busy.get() {
        w.say("Something is still running. Wait for it to finish.");
        if let Some(t) = then {
            t(bus::err("Shield is busy. Try again in a moment"));
        }
        return;
    }
    let how = if x.job.needs_root() {
        "Your PC asks for an administrator's password, then runs exactly this:"
    } else {
        "This runs as you, without a password:"
    };
    // Whoever asked, the person must know that it wasn't them.
    let about = if then.is_some() {
        format!("Your local AI asks for this fix, for \u{201c}{}\u{201d}. The command is Shield's own, not the AI's. If you didn't expect this, choose Cancel.\n\n{how}", tame(&f.title))
    } else {
        how.to_string()
    };
    let d = adw::AlertDialog::new(Some(&format!("{}?", tame(&x.title))), Some(&about));
    let c = block(&tame(&x.job.line()), "command");
    // Selectable text would show up selected here, as if something were wrong with it.
    c.set_selectable(false);
    d.set_extra_child(Some(&c));
    d.add_response("cancel", "Cancel");
    d.add_response("go", "Run it");
    d.set_response_appearance("go", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("cancel"));
    d.set_close_response("cancel");
    let (w1, f, x, b, result) = (w.clone(), f.clone(), x.clone(), b.clone(), result.clone());
    let then = Cell::new(then);
    d.connect_response(None, move |_, r| {
        let then = then.take();
        if r == "go" && !w1.busy.get() {
            run(&w1, &f, &x, &b, &result, then);
        } else if let Some(t) = then {
            t(bus::ok(json!({ "ran": false, "say": "The user said no. Nothing was changed. Don't ask again." })));
        }
    });
    d.present(Some(&w.win));
}

fn run(w: &Rc<Window>, f: &Finding, x: &Fix, b: &gtk::Button, result: &gtk::Box, then: Option<Then>) {
    w.set_busy(true);
    w.changing.set(true);
    b.set_sensitive(false);
    while let Some(c) = result.first_child() {
        result.remove(&c);
    }
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    row.append(&gtk::Spinner::builder().spinning(true).build());
    row.append(&text("Working\u{2026}", ""));
    result.append(&row);
    result.set_visible(true);
    let o = Options::default();
    let (w, b, result) = (w.clone(), b.clone(), result.clone());
    let (f1, x1) = (f.clone(), x.clone());
    let f = f.clone();
    let hold = w.app.hold();
    work(
        move || {
            if demo::on() {
                return Err("This is the demo, so nothing was run.".to_string());
            }
            let d = runner::run(&x1.job, false)?;
            let after = if d.worked { runner::look_again(&f1, &x1.job, &o) } else { Ok(Some(f1.clone())) };
            History::open().tried(&f1.check, &f1.id, &f1.title, &x1.title, runner::helped(d.worked, &after));
            let told = connector::outcome(&d, &after, &Real);
            Ok((d, after, told))
        },
        move |r| {
            w.set_busy(false);
            drop(hold);
            result.remove(&row);
            let mut undo = None;
            let mut out = String::new();
            let (head, class) = match r {
                Err(e) => {
                    if let Some(t) = then {
                        t(bus::ok(json!({ "ran": false, "say": e })));
                    }
                    (e, "poor")
                }
                Ok((d, after, told)) => {
                    if let Some(t) = then {
                        t(bus::ok(told));
                    }
                    out = d.output.trim().lines().rev().take(60).collect::<Vec<_>>().into_iter().rev().map(tame).collect::<Vec<_>>().join("\n");
                    undo = changes().into_iter().find(|c| c.0.id == d.id && c.1).map(|c| c.0.id);
                    match after {
                        _ if !d.worked => ("The command reported an error, so it may not be done.".into(), "poor"),
                        Ok(None) => {
                            w.gone(&f);
                            ("Done. Shield looked again, and it's taken care of.".into(), "good")
                        }
                        Ok(Some(_)) => ("The command ran, but Shield still sees the same thing.".into(), "poor"),
                        Err(e) => (format!("Done. {e}"), "good"),
                    }
                }
            };
            result.append(&text(&head, class));
            if !out.is_empty() {
                result.append(&gtk::Expander::builder().label("What the command said").child(&block(&out, "")).build());
            }
            // Fixed: the button stays off, and the list is brought up to date on the way out.
            b.set_sensitive(class == "poor");
            let mut more = vec![];
            if class == "good" {
                let w1 = w.clone();
                more.push(button("Show what's left", "", move |_| w1.fill(None)));
            }
            if let Some(id) = undo {
                let w1 = w.clone();
                more.push(button("Take it back\u{2026}", "", move |_| crate::dialogs::undo(&w1, &id)));
            }
            if !more.is_empty() {
                result.append(&buttons(&more.iter().collect::<Vec<_>>()));
            }
            // Bring the answer into view.
            let (s, r) = (w.detail.clone(), result.clone());
            glib::timeout_add_local_once(std::time::Duration::from_millis(80), move || {
                let Some(p) = r.compute_bounds(&s) else { return };
                let (a, top, bottom) = (s.vadjustment(), p.y() as f64, (p.y() + p.height()) as f64);
                if bottom > a.page_size() - 24.0 {
                    a.set_value(a.value() + bottom - a.page_size() + 24.0);
                } else if top < 0.0 {
                    a.set_value(a.value() + top - 24.0);
                }
            });
        },
    );
}

pub fn checked(w: &Rc<Window>, s: &Scan) -> gtk::Widget {
    let (page, b) = column();
    let clean = s.findings.is_empty();
    let all = !s.checks.iter().any(|c| matches!(c.outcome, Outcome::Unknown(_)));
    b.append(&text(
        match (clean, all) {
            (true, true) => "Nothing to worry about",
            (true, false) => "Nothing to worry about in what Shield could check",
            _ => "What was checked",
        },
        "title-2",
    ));
    b.append(&text("Shield only calls something fine when it could really look at it.", "dim-label"));
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    for c in &s.checks {
        let (class, t) = match &c.outcome {
            Outcome::Fine(t) => ("fine", t.clone()),
            Outcome::Found(n) => ("problem", format!("{n} in the list")),
            Outcome::Unknown(t) => ("unknown", format!("Couldn't check. {t}")),
            Outcome::Absent(t) => ("absent", t.clone()),
        };
        let r = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&c.title))
            .subtitle(glib::markup_escape_text(&tame(&t)))
            .activatable(false)
            .build();
        r.add_prefix(&dot(class));
        if class == "unknown" && !s.deep && CHECKS.iter().any(|x| x.id == c.id && x.deeper) {
            let b = gtk::Button::builder()
                .label("Look deeper\u{2026}")
                .valign(gtk::Align::Center)
                .action_name("win.deep")
                .tooltip_text("Asks for an administrator's password; changes nothing")
                .build();
            r.add_suffix(&b);
        }
        list.append(&r);
    }
    b.append(&list);
    let _ = w;
    page.upcast()
}

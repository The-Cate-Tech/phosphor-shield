// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
use crate::theme::Themer;
use crate::{detail, dialogs, with_window, work};
use adw::prelude::*;
use gtk::{gio, glib};
use phosphor_shield::bus::{self, Bus, Request};
use phosphor_shield::history::History;
use phosphor_shield::settings::{set_aside, Settings};
use phosphor_shield::text::when;
use phosphor_shield::{connector, demo, report, runner, APP_ID, BYLINE, VERSION};
use serde_json::{json, Value};
use shield_checks::{scan, Checked, Finding, Level, Options, Outcome, Real, Scan, CHECKS};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;

pub struct Window {
    pub app: adw::Application,
    pub win: adw::ApplicationWindow,
    pub toasts: adw::ToastOverlay,
    pub settings: RefCell<Settings>,
    pub themer: Themer,
    pub bus: RefCell<Option<Bus>>,
    pub scan: RefCell<Scan>,
    pub busy: Cell<bool>,
    /// Something is being changed right now, so the window has to stay.
    pub changing: Cell<bool>,
    /// How many findings the person said are fine.
    pub kept: Cell<usize>,
    /// A fix that an AI asked for is waiting for an answer on screen.
    asking: Cell<bool>,
    /// The button and the place for the result of each fix on the page.
    pub cards: RefCell<Vec<(gtk::Button, gtk::Box)>>,
    pages: gtk::Stack,
    split: adw::NavigationSplitView,
    list: gtk::ListBox,
    summary: gtk::Label,
    pub detail: gtk::ScrolledWindow,
    detail_page: adw::NavigationPage,
    progress: gtk::ProgressBar,
    progress_text: gtk::Label,
    scan_button: gtk::Button,
    actions: RefCell<Vec<gio::SimpleAction>>,
}

pub fn text(s: &str, class: &str) -> gtk::Label {
    let l = gtk::Label::builder().label(s).xalign(0.0).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).build();
    class.split(' ').filter(|c| !c.is_empty()).for_each(|c| l.add_css_class(c));
    l
}

pub fn dot(class: &str) -> gtk::Box {
    let d = gtk::Box::builder().valign(gtk::Align::Center).halign(gtk::Align::Center).build();
    d.add_css_class("dot");
    d.add_css_class(class);
    d
}

pub fn level(l: Level) -> (&'static str, &'static str) {
    match l {
        Level::Serious => ("serious", "SERIOUS"),
        Level::Problem => ("problem", "WEAK SPOT"),
        Level::Note => ("note", "GOOD TO KNOW"),
    }
}

/// What the row in the list stands for.
#[derive(Clone, PartialEq)]
enum Row {
    Finding(String),
    Checked,
}

impl Window {
    pub fn new(app: &adw::Application) -> Rc<Window> {
        let settings = Settings::load();
        let themer = Themer::install();
        themer.apply(&settings.look);

        let win = adw::ApplicationWindow::builder()
            .application(app)
            .title("Phosphor Shield")
            .default_width(1060)
            .default_height(740)
            .width_request(360)
            .height_request(420)
            .build();
        let scan_button = gtk::Button::builder()
            .label("Scan again")
            .tooltip_text("Look at everything again (Ctrl+R)")
            .action_name("win.scan")
            .visible(false)
            .build();
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&adw::WindowTitle::new("Phosphor Shield", "")));
        header.pack_start(&scan_button);
        let menu = gio::Menu::new();
        let part = |rows: &[(&str, &str)]| {
            let m = gio::Menu::new();
            rows.iter().for_each(|(l, a)| m.append(Some(l), Some(a)));
            m
        };
        menu.append_section(None, &part(&[("Look deeper\u{2026}", "win.deep"), ("Known holes Shield looks for", "win.known")]));
        menu.append_section(None, &part(&[("History and undo", "win.history"), ("Report for asking for help", "win.report")]));
        menu.append_section(None, &part(&[("Settings", "win.settings"), ("Keyboard shortcuts", "win.keys"), ("About Phosphor Shield", "win.about")]));
        header.pack_end(&gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).primary(true).tooltip_text("Menu").build());

        // First page: one big button.
        let go = gtk::Button::builder().label("Check my PC").halign(gtk::Align::Center).action_name("win.scan").build();
        go.add_css_class("pill");
        go.add_css_class("suggested-action");
        let more = gtk::Button::builder().label("Look deeper, with my password").halign(gtk::Align::Center).action_name("win.deep").build();
        more.add_css_class("flat");
        more.set_tooltip_text(Some("Also reads the firewall's rules, SSH settings, passwords and signs of tampering. Changes nothing"));
        let start = gtk::Box::new(gtk::Orientation::Vertical, 10);
        start.append(&go);
        start.append(&more);
        let last = History::open().last().map(|l| format!("\n\nLast scan: {}, {}", when(l.time), count(l.scan.findings.len()))).unwrap_or_default();
        let welcome = adw::StatusPage::builder()
            .icon_name(APP_ID)
            .title("How safe is this PC?")
            .description(glib::markup_escape_text(&format!("Shield looks for open doors, missing updates and known holes, and tells you what to do in plain English. Looking changes nothing, and nothing leaves this PC.{last}")))
            .child(&start)
            .build();

        // Second page: looking.
        let progress = gtk::ProgressBar::builder().width_request(280).halign(gtk::Align::Center).build();
        let progress_text = text("", "dim-label");
        progress_text.set_halign(gtk::Align::Center);
        let b = gtk::Box::new(gtk::Orientation::Vertical, 14);
        b.append(&progress);
        b.append(&progress_text);
        let looking = adw::StatusPage::builder().icon_name(APP_ID).title("Looking\u{2026}").child(&b).build();

        // Third page: what was found.
        let summary = text("", "title-4");
        summary.set_margin_start(16);
        summary.set_margin_end(12);
        summary.set_margin_top(14);
        summary.set_margin_bottom(6);
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::Browse).build();
        list.add_css_class("navigation-sidebar");
        let side = gtk::Box::new(gtk::Orientation::Vertical, 0);
        side.append(&summary);
        side.append(&gtk::ScrolledWindow::builder().child(&list).hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).build());
        let detail = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).build();
        // On a narrow window the two parts take turns, and this is the way back.
        let back = gtk::Button::builder().label("Back to the list").halign(gtk::Align::Start).visible(false).margin_start(10).margin_top(8).build();
        back.add_css_class("flat");
        let right = gtk::Box::new(gtk::Orientation::Vertical, 0);
        right.append(&back);
        right.append(&detail);
        let detail_page = adw::NavigationPage::builder().title("Details").child(&right).build();
        let split = adw::NavigationSplitView::builder()
            .sidebar(&adw::NavigationPage::builder().title("Findings").child(&side).build())
            .content(&detail_page)
            .min_sidebar_width(270.0)
            .max_sidebar_width(380.0)
            .sidebar_width_fraction(0.34)
            .build();
        split.bind_property("collapsed", &back, "visible").sync_create().build();
        let s = split.clone();
        back.connect_clicked(move |_| s.set_show_content(false));

        let pages = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).vexpand(true).build();
        pages.add_named(&welcome, Some("welcome"));
        pages.add_named(&looking, Some("looking"));
        pages.add_named(&split, Some("results"));

        let foot = gtk::Box::builder().spacing(8).margin_start(8).margin_end(12).margin_top(2).margin_bottom(3).build();
        let version = gtk::Button::builder().label(format!("Phosphor Shield {VERSION}")).tooltip_text("Check for updates").build();
        version.add_css_class("flat");
        version.add_css_class("by-line");
        dialogs::update_button(&version);
        foot.append(&version);
        let by = text(BYLINE, "by-line");
        by.set_hexpand(true);
        by.set_halign(gtk::Align::End);
        by.set_wrap(false);
        by.set_ellipsize(gtk::pango::EllipsizeMode::End);
        foot.append(&by);

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&pages));
        view.add_bottom_bar(&foot);
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&view));
        win.set_content(Some(&toasts));
        let narrow = adw::Breakpoint::new(adw::BreakpointCondition::parse("max-width: 720sp").unwrap());
        narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
        win.add_breakpoint(narrow);

        let w = Rc::new(Window {
            app: app.clone(),
            win,
            toasts,
            settings: RefCell::new(settings),
            themer,
            bus: RefCell::default(),
            scan: RefCell::default(),
            busy: Cell::new(false),
            changing: Cell::new(false),
            kept: Cell::new(0),
            asking: Cell::new(false),
            cards: RefCell::default(),
            pages,
            split,
            list,
            summary,
            detail,
            detail_page,
            progress,
            progress_text,
            scan_button,
            actions: RefCell::default(),
        });
        w.wire();
        if w.settings.borrow().bus {
            if let Err(e) = w.link(true) {
                w.say(&format!("Phosphor Link is off: {e}"));
            }
        }
        w
    }

    fn wire(self: &Rc<Self>) {
        let act = |name: &str, keys: &[&str], f: fn(&Rc<Window>)| {
            let a = gio::SimpleAction::new(name, None);
            let w = Rc::downgrade(self);
            a.connect_activate(move |_, _| {
                if let Some(w) = w.upgrade() {
                    f(&w);
                }
            });
            self.win.add_action(&a);
            self.app.set_accels_for_action(&format!("win.{name}"), keys);
            a
        };
        let slow = vec![act("scan", &["<Ctrl>r", "F5"], |w| w.start(false)), act("deep", &["<Ctrl>d"], |w| w.start(true))];
        act("history", &["<Ctrl>h"], dialogs::history);
        act("known", &[], dialogs::known);
        act("report", &["<Ctrl>e"], dialogs::report);
        act("settings", &["<Ctrl>comma"], dialogs::settings);
        act("keys", &["<Ctrl>question"], dialogs::keys);
        act("about", &["F1"], dialogs::about);
        act("close", &["<Ctrl>w", "<Ctrl>q"], |w| w.win.close());
        *self.actions.borrow_mut() = slow;

        let w = Rc::downgrade(self);
        self.list.connect_row_selected(move |_, r| {
            let (Some(w), Some(r)) = (w.upgrade(), r) else { return };
            w.show_row(r);
        });
        // Clicking the row that's already chosen still opens it on a narrow window.
        let w = Rc::downgrade(self);
        self.list.connect_row_activated(move |_, _| {
            if let Some(w) = w.upgrade() {
                w.split.set_show_content(true);
            }
        });
        let w = Rc::downgrade(self);
        self.win.connect_close_request(move |_| {
            let Some(w) = w.upgrade().filter(|w| w.changing.get()) else { return glib::Propagation::Proceed };
            w.say("A fix is still running. Close Shield when it's done.");
            glib::Propagation::Stop
        });
    }

    pub fn say(&self, t: &str) {
        self.toasts.add_toast(adw::Toast::builder().title(glib::markup_escape_text(t)).timeout(6).build());
    }

    /// One thing at a time: while something runs, nothing else can be started.
    pub fn set_busy(&self, on: bool) {
        self.busy.set(on);
        if !on {
            self.changing.set(false);
        }
        self.actions.borrow().iter().for_each(|a| a.set_enabled(!on));
    }

    /// After a mistake of Shield's own: be usable again.
    pub fn unstick(&self) {
        self.asking.set(false);
        self.set_busy(false);
        if self.pages.visible_child_name().as_deref() == Some("looking") {
            self.pages.set_visible_child_name("welcome");
        }
    }

    pub fn start(self: &Rc<Self>, deep: bool) {
        if self.busy.get() {
            return;
        }
        self.set_busy(true);
        self.progress.set_fraction(0.0);
        self.progress_text.set_label(if deep {
            "This part needs an administrator's password. It only reads."
        } else {
            "Reading only. Nothing is changed."
        });
        self.pages.set_visible_child_name("looking");
        let w = self.clone();
        work(
            move || look(deep),
            move |(s, trouble)| {
                w.set_busy(false);
                if let Some(e) = trouble {
                    w.say(&e);
                }
                w.show(s);
            },
        );
    }

    pub fn show(self: &Rc<Self>, s: Scan) {
        if !demo::on() {
            History::open().note(&s);
        }
        let mut s = s;
        if !demo::on() {
            self.kept.set(set_aside(&mut s, &self.settings.borrow().kept));
        }
        *self.scan.borrow_mut() = s;
        self.scan_button.set_visible(true);
        self.pages.set_visible_child_name("results");
        self.fill(None);
    }

    /// Build the list again, keeping the choice where possible.
    pub fn fill(self: &Rc<Self>, choose: Option<&str>) {
        self.list.remove_all();
        let scan = self.scan.borrow().clone();
        let unknown = scan.checks.iter().filter(|c| matches!(c.outcome, Outcome::Unknown(_))).count();
        self.summary.set_label(&headline(&scan));
        for f in &scan.findings {
            let (class, word) = level(f.level);
            self.add_row(&f.id, class, &f.title, word);
        }
        let done =
            format!("{} parts checked{}", scan.checks.len() - unknown, if unknown > 0 { format!(", {unknown} couldn't be") } else { String::new() });
        self.add_row("", if unknown > 0 { "unknown" } else { "fine" }, "What was checked", &done);
        let at = choose.and_then(|id| scan.findings.iter().position(|f| f.id == id)).unwrap_or(0);
        // Choosing a row shows it; on a narrow window stay on the list until someone picks.
        if let Some(r) = self.list.row_at_index(at as i32) {
            self.list.select_row(Some(&r));
        }
        self.split.set_show_content(choose.is_some());
    }

    fn add_row(&self, id: &str, class: &str, title: &str, sub: &str) {
        let b = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        b.append(&dot(class));
        let t = gtk::Box::new(gtk::Orientation::Vertical, 2);
        t.set_hexpand(true);
        t.append(&text(title, "row-title"));
        t.append(&text(sub, "caption dim-label"));
        b.append(&t);
        let r = gtk::ListBoxRow::builder().child(&b).name(id).build();
        r.update_property(&[gtk::accessible::Property::Label(&format!("{title}. {sub}"))]);
        self.list.append(&r);
    }

    fn show_row(self: &Rc<Self>, r: &gtk::ListBoxRow) {
        let id = r.widget_name().to_string();
        let row = if id.is_empty() || id == "GtkListBoxRow" { Row::Checked } else { Row::Finding(id) };
        let scan = self.scan.borrow().clone();
        let page = match &row {
            Row::Finding(id) => match scan.findings.iter().find(|f| f.id == *id) {
                Some(f) => {
                    self.detail_page.set_title(&f.title);
                    detail::finding(self, f)
                }
                None => {
                    self.detail_page.set_title("Fixed");
                    adw::StatusPage::builder().title("Fixed").description("Shield looked again, and this is taken care of.").build().upcast()
                }
            },
            Row::Checked => {
                self.detail_page.set_title("What was checked");
                detail::checked(self, &scan)
            }
        };
        self.detail.set_child(Some(&page));
        self.detail.vadjustment().set_value(0.0);
        self.split.set_show_content(true);
    }

    /// A fix helped: take the finding off the list.
    pub fn gone(self: &Rc<Self>, f: &Finding) {
        let mut s = self.scan.borrow_mut();
        s.findings.retain(|x| x.id != f.id);
        let left = s.findings.iter().filter(|x| x.check == f.check).count();
        if let Some(c) = s.checks.iter_mut().find(|c| c.id == f.check) {
            c.outcome =
                if left > 0 { Outcome::Found(left) } else { Outcome::Fine(CHECKS.iter().find(|x| x.id == f.check).map_or("", |x| x.fine).into()) };
        }
        let now = s.clone();
        drop(s);
        self.mark_fixed(&f.id);
        self.summary.set_label(&headline(&now));
        if !demo::on() {
            History::open().note(&now);
        }
    }

    /// Keep the row, so it's clear what just changed, but show that it's dealt with.
    fn mark_fixed(&self, id: &str) {
        let mut next = self.list.first_child();
        while let Some(r) = next {
            next = r.next_sibling();
            if r.widget_name() != id {
                continue;
            }
            let Some(b) = r.first_child() else { return };
            if let Some(d) = b.first_child() {
                ["serious", "problem", "note"].iter().for_each(|c| d.remove_css_class(c));
                d.add_css_class("fine");
            }
            if let Some(l) = b.last_child().and_then(|t| t.last_child()).and_downcast::<gtk::Label>() {
                l.set_label("FIXED");
            }
        }
    }

    /// "That's fine": take it off the list from now on.
    pub fn keep(self: &Rc<Self>, f: &Finding) {
        if !demo::on() {
            let mut s = self.settings.borrow_mut();
            if !s.kept.contains(&f.id) {
                s.kept.push(f.id.clone());
            }
            s.save();
        }
        let mut s = self.scan.borrow().clone();
        self.kept.set(self.kept.get() + set_aside(&mut s, std::slice::from_ref(&f.id)));
        *self.scan.borrow_mut() = s;
        self.fill(None);
        self.say("Noted. Settings can show it again.");
    }

    pub fn terminal(&self, id: &str) {
        let run = format!("phosphor-shield explain {id}; exec bash");
        for (t, dash) in
            [("phosphor-terminal", "--"), ("pt-term", "--"), ("ptyxis", "--"), ("gnome-terminal", "--"), ("kgx", "--"), ("konsole", "-e")]
        {
            if std::process::Command::new(t).args([dash, "bash", "-c", &run]).stdin(std::process::Stdio::null()).spawn().is_ok() {
                return;
            }
        }
        self.say("No terminal app was found. The command can still be copied.");
    }

    pub fn copy(&self, t: &str) {
        self.win.clipboard().set_text(t);
        self.say("Copied");
    }

    // ---- Phosphor Link ---------------------------------------------------------------

    pub fn link(&self, on: bool) -> Result<(), String> {
        *self.bus.borrow_mut() = None;
        if on {
            *self.bus.borrow_mut() = Some(Bus::start(|r| with_window(move |w| w.answer(r)))?);
        }
        Ok(())
    }

    /// `phosphor-shield link on` in a terminal counts for a window that's already open too.
    pub fn relink(&self) {
        let on = Settings::load().bus;
        if on != self.bus.borrow().is_some() {
            self.settings.borrow_mut().bus = on;
            if let Err(e) = self.link(on) {
                self.say(&format!("Phosphor Link is off: {e}"));
            }
        }
    }

    /// The scan on screen, or the last one if this window hasn't looked yet.
    fn latest(&self) -> Option<(Scan, Option<u64>)> {
        let s = self.scan.borrow();
        if !s.checks.is_empty() {
            return Some((s.clone(), None));
        }
        History::open().last().filter(|_| !demo::on()).map(|l| (l.scan, Some(l.time)))
    }

    fn answer(self: &Rc<Self>, r: Request) {
        let Request { tool, args, reply } = r;
        let no = |e: &str| {
            let _ = reply.send(bus::err(e));
        };
        if !Settings::load().bus {
            no(connector::OFF);
            self.relink();
            return;
        }
        if tool == "scan" {
            if self.busy.get() || self.asking.get() {
                return no("Shield is busy, or waiting for the user's answer. Try again in a moment");
            }
            let w = self.clone();
            self.set_busy(true);
            work(
                move || {
                    let s = look(false).0;
                    (connector::list(&s, None, &Real), s)
                },
                move |(a, s)| {
                    w.set_busy(false);
                    let _ = reply.send(bus::ok(a));
                    w.show(s);
                },
            );
            return;
        }
        if tool == "history" {
            work(|| connector::history(&Real), move |a| drop(reply.send(bus::ok(a))));
            return;
        }
        let Some((s, time)) = self.latest() else { return no("Nothing has been looked at yet. Use scan first") };
        let id = args["id"].as_str().unwrap_or("").to_string();
        match tool.as_str() {
            "findings" => work(move || connector::list(&s, time, &Real), move |a| drop(reply.send(bus::ok(a)))),
            "report" => work(move || report::write(&Real, &s, false), move |t| drop(reply.send(bus::ok(json!(t))))),
            "explain" => work(
                move || connector::pick(&s, &id, &Real).map(|f| connector::explain(&f, &Real)),
                move |a| drop(reply.send(a.map_or_else(bus::err, bus::ok))),
            ),
            "fix" => {
                if self.busy.get() || self.asking.get() {
                    return no("Shield is busy, or waiting for the user's answer. Don't ask again until it has answered");
                }
                let n = match connector::which(&args["fix"]) {
                    Ok(n) => n,
                    Err(e) => return no(&e),
                };
                self.asking.set(true);
                self.set_busy(true);
                let w = self.clone();
                work(
                    move || {
                        let f = connector::pick(&s, &id, &Real)?;
                        let f = if demo::on() { f } else { runner::refresh(&f, &s)?.0 };
                        let there = f.fixes.len();
                        if n > there {
                            return Err(format!("Shield has {there} fixes for this. Use explain to see them"));
                        }
                        Ok((s, f))
                    },
                    move |r| {
                        w.set_busy(false);
                        match r {
                            Ok((s, f)) => w.put_to_person(s, f, n, reply),
                            Err(e) => {
                                w.asking.set(false);
                                let _ = reply.send(bus::err(e));
                            }
                        }
                    },
                );
            }
            t => no(&format!("There is no tool called {t}")),
        }
    }

    /// Show the finding with its fix, and ask. Only a click here runs anything (D18).
    fn put_to_person(self: &Rc<Self>, mut s: Scan, f: Finding, n: usize, reply: Sender<Value>) {
        if let Some(old) = s.findings.iter_mut().find(|x| x.id == f.id) {
            *old = f.clone();
        }
        *self.scan.borrow_mut() = s;
        self.scan_button.set_visible(true);
        self.pages.set_visible_child_name("results");
        self.fill(Some(&f.id));
        self.win.present();
        let card = self.cards.borrow().get(n - 1).cloned();
        let Some((button, result)) = card else {
            self.asking.set(false);
            let _ = reply.send(bus::err("Shield couldn't show that fix"));
            return;
        };
        let w = self.clone();
        detail::ask(
            self,
            &f,
            &f.fixes[n - 1],
            &button,
            &result,
            Some(Box::new(move |a| {
                w.asking.set(false);
                let _ = reply.send(a);
            })),
        );
    }
}

fn headline(s: &Scan) -> String {
    match (s.findings.iter().filter(|f| f.level < Level::Note).count(), s.findings.len()) {
        (0, 0) => "Nothing to worry about".to_string(),
        (0, _) => "No weak spots. A few choices".to_string(),
        (1, _) => "1 thing needs attention".to_string(),
        (n, _) => format!("{n} things need attention"),
    }
}

fn count(n: usize) -> String {
    match n {
        0 => "nothing found".into(),
        1 => "1 finding".into(),
        n => format!("{n} findings"),
    }
}

/// Runs off the window's thread.
fn look(deep: bool) -> (Scan, Option<String>) {
    let mut o = Options::default();
    let mut trouble = None;
    if demo::on() {
        o.deep = deep.then(demo::deep);
        std::thread::sleep(std::time::Duration::from_millis(400));
        return (scan(&demo::pc(), &o, &|_| {}), None);
    }
    if deep {
        match runner::deep(false) {
            Ok(d) => o.deep = Some(d),
            Err(e) => trouble = Some(e),
        }
    }
    let n = AtomicUsize::new(0);
    let s = scan(&Real, &o, &|c: &Checked| {
        let (n, title) = (n.fetch_add(1, Ordering::Relaxed) + 1, c.title.clone());
        with_window(move |w| {
            w.progress.set_fraction(n as f64 / CHECKS.len() as f64);
            w.progress_text.set_label(&title);
        });
    });
    (s, trouble)
}

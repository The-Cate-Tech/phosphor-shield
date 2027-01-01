// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Phosphor Shield in the terminal. Works without a desktop, over SSH, and at the
//! text screen you land on when graphics are what broke. Links no GTK on purpose (D19).

use phosphor_shield::history::{changes, History};
use phosphor_shield::settings::{set_aside, Settings};
use phosphor_shield::text::{tame, when, wrap};
use phosphor_shield::{bus, connector, report, runner, selftest, BYLINE, HOME_PAGE, VERSION};
use shield_checks::{scan, watchlist, ByHand, Finding, Fix, Level, Options, Outcome, Real, Risk, Scan, CHECKS};
use std::io::{IsTerminal, Write};
use std::process::{Command, ExitCode};

const HELP: &str = "Phosphor Shield: checks how safe this PC is, and says what to do about it in plain English

  phosphor-shield                  open the window, or scan if there's no desktop
  phosphor-shield scan             check this PC
      --deep                       also what only an administrator can read (asks for your password)
      --all                        also list what was checked and fine
      --json                       for other programs
  phosphor-shield explain ID       everything about one finding
      --risky                      also show commands that can do real damage
  phosphor-shield fix ID           show a fix, and make it if you say yes
  phosphor-shield keep ID          that's fine as it is, don't show it again
  phosphor-shield keep --clear     show everything again
  phosphor-shield known            the list of known holes Shield looks for, and its date
  phosphor-shield history          what was found and changed before
  phosphor-shield undo NUMBER      take a change back
  phosphor-shield report           a report for asking for help, without your names and addresses
      --ai                         with instructions for an AI assistant on top
      --save FILE                  write it to a file
  phosphor-shield link [on|off]    let Phosphor Local AI ask Shield things (off at first)
  phosphor-shield call TOOL [JSON] what Phosphor Local AI runs: one question, one answer
  phosphor-shield --selftest       check that Shield itself works here
  phosphor-shield --tool-schema    what Phosphor and local AI models can ask it
  phosphor-shield --version

ID is the word in [brackets] in a scan, or its number. Scanning only reads and sends nothing.
Nothing is ever changed without you agreeing to the exact command first.";

struct Say {
    color: bool,
    width: usize,
}

impl Say {
    fn new() -> Say {
        let tty = std::io::stdout().is_terminal();
        let mut w: libc::winsize = unsafe { std::mem::zeroed() };
        unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut w) };
        let width = if tty && w.ws_col > 0 { (w.ws_col as usize).clamp(40, 92) } else { 80 };
        Say { color: tty && std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").is_ok_and(|t| t != "dumb"), width }
    }
    fn c(&self, code: &str, t: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{t}\x1b[0m")
        } else {
            t.to_string()
        }
    }
    fn green(&self, t: &str) -> String {
        self.c("32", t)
    }
    fn dim(&self, t: &str) -> String {
        self.c("2", t)
    }
    fn bold(&self, t: &str) -> String {
        self.c("1", t)
    }
    fn wrap(&self, t: &str, indent: &str) {
        print!("{}", wrap(&tame(&t.replace('\n', " ")), self.width, indent));
    }
    // Words, not symbols: the text screen without a desktop can't draw many symbols.
    fn level(&self, l: Level) -> String {
        match l {
            Level::Serious => self.c("1;31", "SERIOUS"),
            Level::Problem => self.c("1;33", "WEAK SPOT"),
            Level::Note => self.c("1;36", "NOTE"),
        }
    }
}

fn main() -> ExitCode {
    // `phosphor-shield scan | head` ends quietly.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let r = match args.first().map(String::as_str) {
        None => return open(),
        Some("--help" | "-h" | "help") => {
            println!("{HELP}\n\nPhosphor Shield {VERSION}. {BYLINE}\n{HOME_PAGE}");
            Ok(0)
        }
        Some("--version" | "-V") => {
            println!("phosphor-shield {VERSION}");
            Ok(0)
        }
        Some("--selftest") => Ok(selftest::run() as u8),
        Some("--tool-schema") => {
            println!("{}", serde_json::to_string_pretty(&bus::tool_schema()).unwrap());
            Ok(0)
        }
        Some("scan") => cmd_scan(&args[1..]),
        Some("explain" | "show") => cmd_explain(&args[1..]),
        Some("fix") => cmd_fix(&args[1..]),
        Some("keep") => cmd_keep(&args[1..]),
        Some("known") => cmd_known(),
        Some("history") => cmd_history(),
        Some("undo") => cmd_undo(&args[1..]),
        Some("link") => cmd_link(&args[1..]),
        Some("call") => cmd_call(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some(x) => {
            eprintln!("phosphor-shield: there's no command {x:?}\n\n{HELP}");
            Ok(2)
        }
    };
    match r {
        Ok(n) => ExitCode::from(n),
        Err(e) => {
            let _ = std::io::stdout().flush();
            eprint!("{}", wrap(&tame(&e), Say::new().width, ""));
            ExitCode::from(2)
        }
    }
}

/// The window if there is a desktop, else a scan right here.
fn open() -> ExitCode {
    if let Some(w) = phosphor_shield::window() {
        match Command::new(w).status() {
            Ok(s) if s.success() => return ExitCode::SUCCESS,
            // 127: a library the window needs isn't there.
            Ok(s) if s.code() == Some(127) => {
                eprintln!("The window needs GTK 4: sudo dnf install gtk4 libadwaita libglvnd-gles\nHere is the scan in the terminal instead.\n")
            }
            _ => eprintln!("The window couldn't open. Here is the scan in the terminal instead.\n"),
        }
    }
    ExitCode::from(cmd_scan(&[]).unwrap_or(2))
}

fn take(args: &[String], known: &[&str]) -> Result<Vec<String>, String> {
    match args.iter().find(|a| a.starts_with('-') && !known.contains(&a.as_str())) {
        Some(a) => Err(format!("There's no option {a} here. See phosphor-shield --help")),
        None => Ok(args.iter().filter(|a| !a.starts_with('-')).cloned().collect()),
    }
}

fn full_scan(o: &Options, quiet: bool) -> Scan {
    let live = !quiet && std::io::stderr().is_terminal();
    let n = std::sync::atomic::AtomicUsize::new(0);
    if live {
        eprint!("Looking...");
    }
    let s = scan(&Real, o, &|c| {
        if live {
            let n = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprint!("\r\x1b[KLooking... {n} of {}: {}", CHECKS.len(), c.title);
        }
    });
    if live {
        eprint!("\r\x1b[K");
    }
    s
}

fn cmd_scan(args: &[String]) -> Result<u8, String> {
    if !take(args, &["--deep", "--all", "--json"])?.is_empty() {
        return Err("scan takes no words after it. See phosphor-shield --help".into());
    }
    let has = |a: &str| args.iter().any(|x| x == a);
    let p = Say::new();
    let mut o = Options::default();
    if has("--deep") {
        o.deep = Some(runner::deep(true)?);
    }
    let mut s = full_scan(&o, has("--json"));
    History::open().note(&s);
    let kept = set_aside(&mut s, &Settings::load().kept);
    let worst = s.findings.iter().any(|f| f.level < Level::Note);
    if has("--json") {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "version": VERSION, "findings": s.findings, "checks": s.checks })).unwrap());
        return Ok(worst.into());
    }
    let count = |l| s.findings.iter().filter(|f| f.level == l).count();
    let many = |n: usize, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    println!();
    if s.findings.is_empty() {
        let all = !s.checks.iter().any(|c| matches!(c.outcome, Outcome::Unknown(_)));
        println!(
            "{}",
            p.green(if all { "Shield found nothing to worry about." } else { "Shield found nothing to worry about in what it could check." })
        );
    } else {
        let parts: Vec<String> = [(count(Level::Serious), "serious thing"), (count(Level::Problem), "weak spot"), (count(Level::Note), "note")]
            .into_iter()
            .filter(|x| x.0 > 0)
            .map(|x| many(x.0, x.1))
            .collect();
        println!("{}", p.bold(&format!("Shield found {}.", parts.join(", "))));
    }
    for (i, f) in s.findings.iter().enumerate() {
        println!("\n{:>2}. {}  {}", i + 1, p.level(f.level), p.bold(&tame(&f.title)));
        p.wrap(&f.what, "    ");
        println!("    {}{}", p.dim(&format!("[{}]", f.id)), if f.fixes.is_empty() { "" } else { " Shield can do this for you" });
    }
    let unknown: Vec<_> = s.checks.iter().filter_map(|c| if let Outcome::Unknown(w) = &c.outcome { Some((c, w)) } else { None }).collect();
    if !unknown.is_empty() {
        println!("\n{}", p.bold("Couldn't check:"));
        for (c, w) in unknown {
            p.wrap(&format!("{}: {w}", c.title), "  ");
        }
    }
    let fine: Vec<_> = s.checks.iter().filter(|c| matches!(c.outcome, Outcome::Fine(_))).collect();
    if has("--all") {
        println!("\n{}", p.bold("Checked and fine:"));
        for c in &s.checks {
            match &c.outcome {
                Outcome::Fine(w) => println!("  {}: {}", c.title, tame(w)),
                Outcome::Absent(w) => println!("  {}", p.dim(&format!("{}: {w}", c.title))),
                _ => {}
            }
        }
    } else if !fine.is_empty() {
        println!();
        p.wrap(&format!("Fine: {}", fine.iter().map(|c| c.title.as_str()).collect::<Vec<_>>().join(", ")), "");
    }
    println!();
    if !s.findings.is_empty() {
        println!("Read more:   phosphor-shield explain 1");
        if let Some(i) = s.findings.iter().position(|f| !f.fixes.is_empty()) {
            println!("Fix it:      phosphor-shield fix {}", i + 1);
        }
    }
    if kept > 0 {
        println!("Not shown:   {kept} that you said {} fine. Show again: phosphor-shield keep --clear", if kept == 1 { "is" } else { "are" });
    }
    if !s.deep {
        println!("Look deeper: phosphor-shield scan --deep");
    }
    Ok(worst.into())
}

/// A finding by number in the last scan, by id, or by the start of an id. Looked at afresh.
fn find(what: &str) -> Result<(Finding, Options), String> {
    let last = History::open().last().ok_or("Scan first: phosphor-shield scan")?;
    // Numbers count what the scan showed; a name also finds what was set aside.
    let mut shown = last.scan.clone();
    set_aside(&mut shown, &Settings::load().kept);
    let all = &last.scan.findings;
    let old = match what.parse::<usize>() {
        Ok(n) => shown.findings.get(n.wrapping_sub(1)).ok_or(format!("The last scan showed {} findings.", shown.findings.len()))?,
        Err(_) => match all.iter().find(|f| f.id == what) {
            Some(f) => f,
            None => match all.iter().filter(|f| f.id.starts_with(what)).collect::<Vec<_>>()[..] {
                [f] => f,
                [] => return Err(format!("Nothing called {what} was in the last scan. Scan again: phosphor-shield scan")),
                ref many => return Err(format!("{what} could be {}.", many.iter().map(|f| f.id.as_str()).collect::<Vec<_>>().join(" or "))),
            },
        },
    };
    runner::refresh(old, &last.scan)
}

fn cmd_explain(args: &[String]) -> Result<u8, String> {
    let w = take(args, &["--risky"])?;
    let risky = args.iter().any(|a| a == "--risky");
    let [w] = &w[..] else { return Err("Which one? For example: phosphor-shield explain 1".into()) };
    let (f, _) = find(w)?;
    let p = Say::new();
    println!("\n{}  {}\n", p.level(f.level), p.bold(&tame(&f.title)));
    p.wrap(&f.what, "");
    if let Some(r) = History::open().recall(&f.id) {
        println!();
        p.wrap(&r, "");
    }
    if !f.evidence.is_empty() {
        println!("\n{}", p.bold("What Shield saw"));
        f.evidence.iter().for_each(|e| println!("  {}", p.dim(&tame(e))));
    }
    for (i, x) in f.fixes.iter().enumerate() {
        println!("\n{}", p.bold(&format!("Fix{}: {}", if f.fixes.len() > 1 { format!(" {}", i + 1) } else { String::new() }, x.title)));
        teach(&p, x);
        println!("  Do it: phosphor-shield fix {}{}", f.id, if i > 0 { format!(" {}", i + 1) } else { String::new() });
    }
    if !f.by_hand.is_empty() {
        println!("\n{}", p.bold("By hand"));
        f.by_hand.iter().for_each(|h| by_hand(&p, &f.id, h, risky));
    }
    Ok(0)
}

/// An extreme step shows its warning first, and its command only when asked for by name (D14).
fn by_hand(p: &Say, id: &str, h: &ByHand, risky: bool) {
    if h.risk != Risk::Extreme {
        p.wrap(&h.why, "  ");
        println!("    {}", p.green(&tame(&h.command)));
        if !h.undo.is_empty() {
            p.wrap(&format!("To take it back: {}", h.undo), "  ");
        }
        println!();
        return;
    }
    let red = |t: &str| p.c("1;31", t);
    let bar = "!".repeat(p.width.min(72));
    println!("{}\n{}\n", red(&bar), red("  STOP. THIS ONE CAN DO REAL DAMAGE. CHECK IT ONLINE FIRST."));
    p.wrap(&h.danger, "  ");
    println!();
    p.wrap("Read about it on these pages before you run it. If they say something else, trust them over Shield:", "  ");
    h.read.iter().for_each(|u| println!("    {u}"));
    println!();
    p.wrap(&format!("The way back: {}", h.undo), "  ");
    println!();
    if risky {
        p.wrap(&h.why, "  ");
        println!("    {}", red(&tame(&h.command)));
    } else {
        p.wrap(&format!("Copied your important files, and read those pages? This shows the command: phosphor-shield explain {id} --risky"), "  ");
    }
    println!("{}\n", red(&bar));
}

fn teach(p: &Say, x: &Fix) {
    x.job.line().lines().for_each(|l| println!("    {}", p.green(&tame(l))));
    let parts = x.job.parts();
    let w = parts.iter().map(|q| q.0.chars().count()).max().unwrap_or(0).min(30);
    for (word, about) in parts.iter().map(|q| (tame(&q.0), &q.1)) {
        println!("      {word:<w$}  {}", p.dim(about));
    }
    println!();
    p.wrap(&x.changes, "  ");
    p.wrap(x.job.undo_text().unwrap_or(x.job.lasting_text()), "  ");
    if let Some(t) = x.job.takes() {
        p.wrap(t, "  ");
    }
}

fn cmd_fix(args: &[String]) -> Result<u8, String> {
    let w = take(args, &[])?;
    if w.is_empty() || w.len() > 2 {
        return Err("Which one? For example: phosphor-shield fix 1".into());
    }
    let p = Say::new();
    let (f, o) = find(&w[0])?;
    if f.fixes.is_empty() {
        return Err(format!("Shield doesn't do this one for you. What you can do yourself: phosphor-shield explain {}", f.id));
    }
    let n = match w.get(1) {
        Some(n) => {
            n.parse::<usize>().ok().filter(|n| (1..=f.fixes.len()).contains(n)).ok_or(format!("There are {} fixes to choose from.", f.fixes.len()))?
        }
        None => 1,
    };
    let x = &f.fixes[n - 1];
    println!("\n{}  {}\n", p.level(f.level), p.bold(&tame(&f.title)));
    println!("{}", p.bold(&x.title));
    teach(&p, x);
    if f.fixes.len() > 1 && w.len() == 1 {
        println!();
        p.wrap(
            &format!("There {} too: phosphor-shield explain {}", if f.fixes.len() == 2 { "is another fix" } else { "are other fixes" }, f.id),
            "  ",
        );
    }
    if let Some(r) = History::open().recall(&f.id) {
        println!();
        p.wrap(&r, "  ");
    }
    println!();
    runner::not_over_ssh(&x.job)?;
    // No --yes on purpose: a person reads it and agrees, each time (D6).
    if !std::io::stdin().is_terminal() {
        return Err("Fixes need a person at the keyboard to agree. Nothing was changed.".into());
    }
    print!("Run this? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut a = String::new();
    let _ = std::io::stdin().read_line(&mut a);
    if !matches!(a.trim().to_lowercase().as_str(), "y" | "yes") {
        println!("Nothing was changed.");
        return Ok(1);
    }
    println!("Working...");
    let d = runner::run(&x.job, true)?;
    if !d.output.trim().is_empty() {
        println!();
        d.output.lines().rev().take(30).collect::<Vec<_>>().iter().rev().for_each(|l| println!("  {}", p.dim(&tame(l))));
        println!();
    }
    let mut log = History::open();
    if !d.worked {
        log.tried(&f.check, &f.id, &f.title, &x.title, Some(false));
        println!("{}", p.c("1;31", "The command reported an error, so it may not be done."));
        return Ok(1);
    }
    let after = runner::look_again(&f, &x.job, &o);
    log.tried(&f.check, &f.id, &f.title, &x.title, runner::helped(d.worked, &after));
    let code = match after {
        Ok(None) => {
            println!("{}", p.green("Done. Shield looked again, and it's taken care of."));
            0
        }
        Err(e) => {
            println!("{}", p.green("Done."));
            p.wrap(&e, "");
            0
        }
        Ok(Some(_)) => {
            println!("{}", p.c("1;33", "The command ran, but Shield still sees the same thing."));
            p.wrap(&format!("See what else you can do: phosphor-shield explain {}", f.id), "");
            1
        }
    };
    if !d.id.is_empty() && changes().iter().any(|r| r.0.id == d.id && r.1) {
        println!("Take it back with: phosphor-shield undo {}", d.id);
    }
    Ok(code)
}

fn cmd_undo(args: &[String]) -> Result<u8, String> {
    let w = take(args, &[])?;
    let [id] = &w[..] else { return Err("Which change? The numbers are in: phosphor-shield history".into()) };
    let p = Say::new();
    let all = changes();
    let (r, can) = all.iter().find(|r| r.0.id.eq_ignore_ascii_case(id)).ok_or(format!("There's no change {id} in the history."))?;
    if !can {
        return Err(format!("{} can't be undone, or already was.", r.id));
    }
    println!("\nThis takes back: {}", tame(&r.command));
    println!("by running:");
    let steps = r.undo().unwrap_or_default();
    for s in steps.iter().take(5) {
        println!("    {}{}", if r.id.starts_with('S') { "sudo " } else { "" }, p.green(&tame(&shield_checks::jobs::quoted(s))));
    }
    if steps.len() > 5 {
        println!("    and {} more like it", steps.len() - 5);
    }
    if !std::io::stdin().is_terminal() {
        return Err("Undoing needs a person at the keyboard to agree. Nothing was changed.".into());
    }
    print!("\nRun this? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut a = String::new();
    let _ = std::io::stdin().read_line(&mut a);
    if !matches!(a.trim().to_lowercase().as_str(), "y" | "yes") {
        println!("Nothing was changed.");
        return Ok(1);
    }
    let d = runner::undo(id, true)?;
    d.output.lines().for_each(|l| println!("  {}", p.dim(&tame(l))));
    println!("{}", if d.worked { p.green("Taken back.") } else { p.c("1;31", "That reported an error; it may not be taken back completely.") });
    Ok(u8::from(!d.worked))
}

fn cmd_keep(args: &[String]) -> Result<u8, String> {
    let w = take(args, &["--clear"])?;
    let mut s = Settings::load();
    if args.iter().any(|a| a == "--clear") {
        s.kept.clear();
        s.save();
        println!("Shield shows everything again.");
        return Ok(0);
    }
    let [w] = &w[..] else { return Err("Which one? For example: phosphor-shield keep 3".into()) };
    let (f, _) = find(w)?;
    if f.level == Level::Serious {
        return Err("This one is serious, so Shield keeps showing it.".into());
    }
    if !s.kept.contains(&f.id) {
        s.kept.push(f.id.clone());
        s.save();
    }
    println!("Noted. Shield no longer shows \u{201c}{}\u{201d}.", tame(&f.title));
    Ok(0)
}

fn cmd_known() -> Result<u8, String> {
    let (p, l) = (Say::new(), watchlist::list());
    println!("\n{}", p.bold(&format!("Known holes on Shield's list, last looked over on {}", l.date)));
    for r in &l.rules {
        println!("\n  {}  {}", p.level(r.level.unwrap_or(Level::Problem)), p.bold(&r.title));
        println!("  {}", p.dim(&format!("{}. Added {}", r.cves.join(", "), r.added)));
    }
    println!("\n{}", p.bold("Hidden parts in apps"));
    for c in &l.components {
        println!("\n  {}", p.bold(&c.title.replace(" here still has", " had")));
        println!("  {}", p.dim(&format!("{}. Added {}", c.app, c.added)));
    }
    println!();
    p.wrap(
        "Shield says something in a scan only if this PC has one of them. All other holes that Rocky has fixed show up under Security updates.",
        "",
    );
    Ok(0)
}

fn cmd_history() -> Result<u8, String> {
    let p = Say::new();
    let h = History::open();
    println!("\n{}", p.bold("Changes Shield made"));
    let c = changes();
    if c.is_empty() {
        println!("  None.");
    }
    for (r, can) in c.iter().take(30) {
        let note = match (&r.undoes, r.worked, can) {
            (Some(u), ..) => format!("took back {u}"),
            (_, false, _) => "reported an error".into(),
            (_, _, true) => format!("undo with: phosphor-shield undo {}", r.id),
            _ => String::new(),
        };
        println!("  {:<4} {}  {}", r.id, when(r.time), tame(&r.command));
        if !note.is_empty() {
            println!("       {}", p.dim(&note));
        }
    }
    println!("\n{}", p.bold("What was found"));
    if h.events.is_empty() {
        println!("  Nothing yet.");
    }
    for e in h.events.iter().rev().take(40) {
        let what = match e.kind.as_str() {
            "found" => p.c("33", "found "),
            "gone" => p.green("gone  "),
            _ => p.c("36", "fix"),
        };
        let more = match (&e.fix, e.worked) {
            (Some(r), Some(true)) => format!(": {r}"),
            (Some(r), None) => format!(": {r} (result not seen yet)"),
            (Some(r), _) => format!(": {r} (didn't solve it)"),
            _ => String::new(),
        };
        println!("  {}  {what}  {}{more}", when(e.time), tame(&e.title));
    }
    Ok(0)
}

fn cmd_link(args: &[String]) -> Result<u8, String> {
    let mut s = Settings::load();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        [w @ ("on" | "off")] => {
            // The one thing a program on the other end must not decide for itself.
            if w == "on" && !std::io::stdin().is_terminal() {
                return Err("Switching Phosphor Link on needs a person at the keyboard.".into());
            }
            s.bus = w == "on";
            s.save();
            if Settings::load().bus != s.bus {
                return Err("The setting couldn't be saved in your home folder.".into());
            }
        }
        _ => return Err("Use: phosphor-shield link on, or: phosphor-shield link off".into()),
    }
    let p = Say::new();
    println!("Phosphor Link is {}.", if s.bus { "on" } else { "off" });
    p.wrap(
        if s.bus {
            "Phosphor Local AI can scan, read what was found (without your names and addresses), and ask for one of Shield's fixes. Nothing runs until you agree to it in Shield's window."
        } else {
            "Nothing can ask Shield anything. Switch it on with: phosphor-shield link on"
        },
        "",
    );
    Ok(0)
}

/// Always one line of JSON, also when something is wrong: a program reads this.
fn cmd_call(args: &[String]) -> Result<u8, String> {
    let more = match args.get(1).map(|a| a.trim()).filter(|a| !a.is_empty()) {
        None => Ok(serde_json::json!({})),
        Some(t) => {
            serde_json::from_str::<serde_json::Value>(t).ok().filter(|v| v.is_object()).ok_or("The part after the tool's name must be a JSON object")
        }
    };
    let a = match (args.first(), more) {
        _ if args.len() > 2 => bus::err("Give one tool and one JSON object"),
        (None, _) => bus::err("Which tool? phosphor-shield --tool-schema lists them"),
        (_, Err(e)) => bus::err(e),
        (Some(t), Ok(v)) => connector::call(t, v, Settings::load().bus),
    };
    println!("{a}");
    Ok(u8::from(a["ok"] != true))
}

fn cmd_report(args: &[String]) -> Result<u8, String> {
    let ai = args.iter().any(|a| a == "--ai");
    let file = match args.iter().position(|a| a == "--save") {
        Some(i) => Some(args.get(i + 1).filter(|f| !f.starts_with('-')).ok_or("--save needs a file name after it")?.clone()),
        None => None,
    };
    let rest = take(args, &["--ai", "--save"])?;
    if rest.len() > usize::from(file.is_some()) {
        return Err("report takes only --ai and --save FILE".into());
    }
    let s = full_scan(&Options::default(), true);
    let t = report::write(&Real, &s, ai);
    println!("{t}");
    let p = Say::new();
    if let Some(f) = file {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(&f).and_then(|mut o| o.write_all(t.as_bytes())).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("{f} already exists, so nothing was saved. Choose another name.")
            } else {
                format!("{f}: {e}")
            }
        })?;
        eprintln!("{}", p.green(&format!("Saved as {f}")));
    }
    eprintln!("Shield took out names, addresses and serial numbers it knows of. Read it once before you share it.");
    Ok(0)
}

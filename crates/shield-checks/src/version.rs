// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dennis Walter Godowsky
//! Which package version is newer. The same rules as rpm's own rpmvercmp.

use std::cmp::Ordering;

fn part(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    let sep = |c: &u8| !c.is_ascii_alphanumeric() && *c != b'~' && *c != b'^';
    loop {
        a = &a[a.iter().take_while(|c| sep(c)).count()..];
        b = &b[b.iter().take_while(|c| sep(c)).count()..];
        let (x, y) = (a.first(), b.first());
        // A tilde comes before everything, even the end. A caret comes after the end only.
        match (x == Some(&b'~'), y == Some(&b'~')) {
            (true, true) => {
                (a, b) = (&a[1..], &b[1..]);
                continue;
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        match (x == Some(&b'^'), y == Some(&b'^')) {
            (true, true) => {
                (a, b) = (&a[1..], &b[1..]);
                continue;
            }
            (true, false) => return if y.is_none() { Ordering::Greater } else { Ordering::Less },
            (false, true) => return if x.is_none() { Ordering::Less } else { Ordering::Greater },
            _ => {}
        }
        let (Some(x), Some(y)) = (x, y) else { return a.len().cmp(&b.len()) };
        let digits = x.is_ascii_digit();
        if digits != y.is_ascii_digit() {
            return if digits { Ordering::Greater } else { Ordering::Less };
        }
        let run = |s: &[u8]| s.iter().take_while(|c| if digits { c.is_ascii_digit() } else { c.is_ascii_alphabetic() }).count();
        let ((p, ra), (q, rb)) = (a.split_at(run(a)), b.split_at(run(b)));
        let o = if digits {
            let strip = |s: &'_ [u8]| s[s.iter().take_while(|c| **c == b'0').count()..].to_vec();
            let (p, q) = (strip(p), strip(q));
            p.len().cmp(&q.len()).then(p.cmp(&q))
        } else {
            p.cmp(q)
        };
        if o != Ordering::Equal {
            return o;
        }
        (a, b) = (ra, rb);
    }
}

/// Compare `epoch:version-release`. No epoch means 0.
pub fn compare(a: &str, b: &str) -> Ordering {
    let cut = |s: &str| {
        let (e, r) = s.split_once(':').unwrap_or(("0", s));
        let (v, r) = r.rsplit_once('-').unwrap_or((r, ""));
        (e.replace("(none)", "0"), v.to_string(), r.to_string())
    };
    let (a, b) = (cut(a), cut(b));
    part(&a.0, &b.0).then(part(&a.1, &b.1)).then(part(&a.2, &b.2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_answers_as_rpm() {
        for (a, b, o) in [
            ("1.0", "1.0", 0),
            ("1.0", "2.0", -1),
            ("2.0.1a", "2.0.1", 1),
            ("5.5p1", "5.5p10", -1),
            ("10xyz", "10.1xyz", -1),
            ("xyz10", "xyz10.1", -1),
            ("1.0010", "1.9", 1),
            ("1.05", "1.5", 0),
            ("6.0.rc1", "6.0", 1),
            ("10b2", "10a1", 1),
            ("1.0~rc1", "1.0", -1),
            ("1.0~rc1", "1.0~rc2", -1),
            ("1.0^", "1.0", 1),
            ("1.0^git1", "1.0.1", -1),
            ("1.0^git1~pre", "1.0^git1", -1),
            ("a", "1", -1),
        ] {
            assert_eq!(part(a, b) as i32, o, "{a} {b}");
            assert_eq!(part(b, a) as i32, -o, "{b} {a}");
        }
        assert!(compare("0:2.39-147.el10_3", "2.39-147.el10_3.2").is_lt());
        assert!(compare("1:1.0-1", "2.0-1").is_gt());
        assert!(compare("6.12.0-264.16.1.el10_3", "6.12.0-264.27.1.el10_3").is_lt());
        assert!(compare("(none):2.0-1", "2.0-1").is_eq());
    }
}

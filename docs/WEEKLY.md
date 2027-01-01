# The weekly look at new vulnerabilities

Once a week, Dennis and Claude go through what's new and decide what Shield should say about it. Most weeks that's a few lines in one file, `data/watchlist.json`, and a point release.

## What already looks after itself

Every hole that Rocky has fixed shows up in **Security updates** without any work here: dnf brings Rocky's own advisories. The watchlist is only for what that check can't say well:

1. **Holes used in attacks now**, or with a public recipe, that deserve plain words and the top of the list.
2. **Holes without an update yet**, where something can be done meanwhile.
3. **Holes that depend on how the PC is set up**, or that need a restart to take effect.

A hole that fits none of these doesn't go on the list. A long list teaches people to ignore it.

## The steps

1. On Rocky 10: `sudo dnf makecache`, save [CISA's list](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), then `python3 scripts/weekly.py --kev FILE`.
2. Search the news for Linux holes that have **no** Rocky advisory yet. The script can't see those.
3. Go through the rules with `bad_up_to`. Has Rocky fixed it? Then replace it with `fixed` and the advisory's number, and take out the workaround.
4. Go through the old rules. One that nearly everyone has updated past can go.
5. Write the new rules. Take the fixed version from Rocky's advisory, never from a news site: Rocky's numbers differ from the original project's.
6. Try every step by hand on a real Rocky 10, and its way back.
7. Change `date` at the top, also in a week without news: it tells people the list is looked after.
8. `cargo test` (it checks every rule, and that anything dangerous carries its warning), a line in CHANGELOG.md, a new version, a new RPM.

New **kinds** of checks, for settings rather than versions, are code in `crates/shield-checks/src/checks/`. They need a test with a good and a bad PC, and must say "couldn't check" when they couldn't.

## A rule

| Key | Meaning |
|---|---|
| `id`, `added`, `title`, `what` | Its name, the day, and what it means in plain English |
| `level` | `serious`: someone could take over the PC with it. `problem`: a weak spot. `note` |
| `cves`, `read` | Its numbers, and where it's from |
| `package` or `running_kernel` | Where the hole is. For the kernel, the one that's running counts |
| `fixed` | The first Rocky version without it: `{"10": "2.39-147.el10_3.2"}`. Then `advisory` is needed |
| `bad_up_to` | No fix yet: the newest version known to have it |
| `needs` | All must be true too: `installed`, `unit_on`, or a `line` in a file |
| `by_hand` | Steps: `why`, `command`, `risk` (`safe`, `careful`, `extreme`), `danger`, `undo`, `read` |

## A hidden part

`components` in the same file: something an app brought along without telling people, found by text inside the app. Add one only when outsiders found it **and** there's a page of the maker's to link.

| Key | Meaning |
|---|---|
| `id`, `added`, `app` | Its name, the day, and the app as people know it |
| `names` | Words in small letters. A folder or program with one in its name is this app |
| `file`, `text` | Which file in the app to look in, and the text that gives the part away. Whole names, not a short word: "umber" is also in "number" |
| `title`, `what`, `clean` | What it is, what the maker says, and which versions no longer have it |
| `settings`, `traces` | The app's settings folder, and files or log lines that show it was at work, each with what it `means`. Say when only outsiders explain it that way |
| `traces_title`, `traces_what` | The words for a PC that only has traces |
| `maker`, `read` | The maker's own statement, and who found it. Both are needed |

Every week: has the maker said more, or has a newer version brought it back?

## Steps

Two rules for steps: an `extreme` one needs what can go wrong, the way back and the maker's page. And a rule can never make Shield run something; it can only explain.

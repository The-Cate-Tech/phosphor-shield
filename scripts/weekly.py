#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Dennis Walter Godowsky
"""For the weekly look at data/watchlist.json (docs/WEEKLY.md). Runs on Rocky 10 after
`sudo dnf makecache`. Lists Rocky's security advisories since the list's date, and marks
the holes that CISA says are being used in attacks. Changes nothing.

  python3 scripts/weekly.py [--since YYYY-MM-DD] [--all] [--kev FILE]

--kev is CISA's list, saved from
https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
Without it, attacks aren't marked, and the output says so."""
import argparse, bz2, glob, gzip, json, lzma, os, subprocess, sys
import xml.etree.ElementTree as ET

here = os.path.dirname(os.path.abspath(__file__))
watch = json.load(open(os.path.join(here, "../data/watchlist.json")))
p = argparse.ArgumentParser()
p.add_argument("--since", default=watch["date"])
p.add_argument("--all", action="store_true", help="also moderate and low ones")
p.add_argument("--kev")
a = p.parse_args()

have = {c for r in watch["rules"] for c in r["cves"]}
kev = {}
if a.kev:
    kev = {v["cveID"]: v["dateAdded"] for v in json.load(open(a.kev))["vulnerabilities"]}


def read(f):
    if f.endswith(".zst"):
        return subprocess.run(["zstd", "-dc", f], check=True, capture_output=True).stdout
    return {".gz": gzip, ".xz": lzma, ".bz2": bz2}.get(os.path.splitext(f)[1], None).open(f).read()


files = glob.glob("/var/cache/dnf/**/*updateinfo.xml*", recursive=True)
if not files:
    sys.exit("No advisories here. Run: sudo dnf makecache")
rows = {}
for f in files:
    for u in ET.fromstring(read(f)).iter("update"):
        if u.get("type") != "security":
            continue
        cves = sorted({r.get("id") for r in u.iter("reference") if (r.get("id") or "").startswith("CVE-")})
        hot = [c for c in cves if c in kev]
        day = max(u.find(k).get("date", "")[:10] for k in ("issued", "updated") if u.find(k) is not None)
        new_attack = any(kev[c] >= a.since for c in hot)
        if day < a.since and not new_attack:
            continue
        level = u.findtext("severity") or "?"
        if level not in ("Critical", "Important") and not hot and not a.all:
            continue
        pk = sorted({(x.get("name"), f'{x.get("version")}-{x.get("release")}') for x in u.iter("package") if x.get("arch") != "src"}, key=lambda x: (len(x[0]), x))
        rows[u.findtext("id")] = (not hot, {"Critical": 0, "Important": 1}.get(level, 2), day, u.findtext("id"), level, pk[0] if pk else ("?", "?"), cves, hot)

print(f"Since {a.since}. On the list already: {', '.join(sorted(have))}")
print("Attacks: " + ("from CISA's list" if a.kev else "NOT CHECKED (no --kev)") + "\n")
for _, _, day, id_, level, (name, ver), cves, hot in sorted(rows.values()):
    mark = "USED IN ATTACKS " if hot else ""
    listed = " (on the list)" if have & set(cves) else ""
    print(f"{day} {level:<9} {id_}  {name} {ver}{listed}\n    {mark}{' '.join(hot or cves[:8])}{' ...' if not hot and len(cves) > 8 else ''}")
print(f"\n{len(rows)} advisories")

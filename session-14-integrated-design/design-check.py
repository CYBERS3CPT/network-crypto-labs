#!/usr/bin/env python3
"""design-check.py — read a network design and say where it disagrees with
itself. It checks consistency; the judgement is yours.

    ./design-check.py brief                         the company: zones, flows, threats, constraints
    ./design-check.py asis                          what every zone can reach today
    ./design-check.py blast --zone guest --expect 0 what a compromised zone reaches in YOUR policy
    ./design-check.py blast --zone guest --expect 9 --as-is     the same question, today
    ./design-check.py check                         policy.csv against requirements.csv and the flows

    -p FILE   policy (default: policy.csv)
    -r FILE   requirements (default: requirements.csv)

Three things this script will not do:

  * Answer `blast` before you have committed to a number (--expect).
  * Accept `any`, `*` or an empty port in a policy. `any` is not a decision,
    it is the absence of one, and it is how the company got here.
  * Say the design is good. A design with no findings agrees with itself.
    So does a very consistent mistake.

Python 3 standard library only. Reads files, touches nothing.
"""
import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def die(msg, code=2):
    print(msg, file=sys.stderr)
    sys.exit(code)


def load_company():
    for d in (".", HERE):
        p = os.path.join(d, "atalaia.json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                return json.load(f)
    die("No atalaia.json here or next to this script. Copy it over from session 14.")


def read_csv(path, columns):
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(line for line in f if line.strip() and not line.startswith("#"))
            missing = [c for c in columns if c not in (reader.fieldnames or [])]
            if missing:
                die(f"{path}: missing column(s) {', '.join(missing)}. Expected: {','.join(columns)}")
            rows = []
            for r in reader:
                if None in r:
                    die(f"{path}: row {r.get('id') or '?'} has too many columns. "
                        "A comma inside `why`? Put the sentence in double quotes.")
                rows.append({k: (v or "").strip() for k, v in r.items()})
            return rows
    except FileNotFoundError:
        die(f"No {path}. Run this from your working folder, or name the file with -p / -r.")


def read_policy(path, co):
    """The policy as a list of rows, or a list of reasons it cannot be used."""
    rows, errors, seen = read_csv(path, ["id", "from", "to", "port", "flow", "why"]), [], {}
    for r in rows:
        who = r["id"] or "a row with no id"
        for side in ("from", "to"):
            if r[side].lower() in ("any", "*", ""):
                errors.append(f"{who}: '{r[side] or 'empty'}' in `{side}`. Name the zone. `any` is how they got here.")
            elif r[side] not in co["zones"]:
                errors.append(f"{who}: there is no zone called '{r[side]}'. Zones: {', '.join(co['zones'])}")
        if not (r["port"].isascii() and r["port"].isdigit() and 0 < int(r["port"]) < 65536):
            errors.append(f"{who}: port '{r['port'] or 'empty'}'. One number per row; two ports are two decisions.")
        if r["from"] == r["to"]:
            errors.append(f"{who}: from and to are the same zone. That traffic never meets the firewall.")
        key = (r["from"], r["to"], r["port"])
        if key in seen:
            errors.append(f"{who}: same rule as {seen[key]}.")
        seen[key] = who
    if not rows:
        errors.append(f"{path} has no rows. Default deny is a fine start and a poor hotel.")
    return rows, errors


def allowed(rows):
    return {(r["from"], r["to"], int(r["port"])) for r in rows}


def as_is(co):
    out = set()
    for src, dst, port in co["as_is"]:
        for z, info in co["zones"].items():
            if z == src or dst not in ("*", z):
                continue
            out |= {(src, z, int(p)) for p in info["services"] if port in ("*", int(p))}
    return out


def reach(rules, zone, co):
    """Internal services this zone can open directly. The internet does not count."""
    return sorted((d, p) for s, d, p in rules
                  if s == zone and co["zones"][d]["inside"] and str(p) in co["zones"][d]["services"])


def cmd_brief(co):
    print(f"\n  {co['company']}\n\n  ZONES")
    for z, i in co["zones"].items():
        print(f"    {z:<9} {i['net']:<16} {i['what']}")
        for p, s in i["services"].items():
            print(f"    {'':<9} {'':<16}   {p:>5}  {s}")
    for title, key in (("THREATS", "threats"), ("CONSTRAINTS", "constraints")):
        print(f"\n  {title}")
        for k, v in co[key].items():
            print(f"    {k}   {v}")
    print("\n  FLOWS THAT MUST KEEP WORKING")
    for k, v in co["flows"].items():
        print(f"    {k}  {v['name']}\n         today: {v['today']}")
    print()


def cmd_asis(co):
    rules = as_is(co)
    print("\n  Internal services each zone can open today:\n")
    for z in co["zones"]:
        r = reach(rules, z, co)
        print(f"    {z:<9} {len(r):>2}   " + ", ".join(f"{d}:{p}" for d, p in r))
    print("\n  Seven of these nine lines are the same line. That is what 'flat' means.\n")


def cmd_blast(co, a):
    if a.zone not in co["zones"]:
        die(f"There is no zone called '{a.zone}'. Zones: {', '.join(co['zones'])}")
    if a.expect is None:
        die("Commit first: --expect N, the number of internal services this zone can open.\n"
            "Being told the number teaches nothing. Being wrong teaches a lot.")
    if a.as_is:
        rules, label = as_is(co), "today"
    else:
        rows, errors = read_policy(a.policy, co)
        if errors:
            die("The policy cannot be read yet:\n  " + "\n  ".join(errors))
        rules, label = allowed(rows), a.policy
    direct = reach(rules, a.zone, co)
    print(f"\n  If '{a.zone}' is compromised ({label}):\n")
    print(f"    you expected   {a.expect}\n    direct reach   {len(direct)}   "
          + (", ".join(f"{d}:{p}" for d, p in direct) or "nothing internal"))
    seen, edge = {a.zone}, [a.zone]
    hop = 1
    while edge:
        nxt = []
        for z in edge:
            for d, p in reach(rules, z, co):
                if d not in seen:
                    seen.add(d)
                    nxt.append(d)
                    if hop > 1:
                        print(f"    hop {hop}          {z} -> {d}:{p}")
        edge, hop = nxt, hop + 1
    print("\n    " + ("Matches." if a.expect == len(direct) else "Not what you expected. Write down why before you change anything."))
    print("    Direct reach is what the firewall permits. The later hops need the attacker to\n"
          "    break each service on the way. Your design decides how many times.\n")


def cmd_check(co, a):
    rows, errors = read_policy(a.policy, co)
    if errors:
        print(f"\n  {a.policy} cannot be loaded into a firewall yet:\n")
        for e in errors:
            print(f"    ! {e}")
        print()
        sys.exit(1)
    rules, notes = allowed(rows), []

    # 1. Does the business still work?
    used = {}
    for fid, f in co["flows"].items():
        hops_all = {(s, d, p) for opt in f["options"] for s, d, ports in opt for p in ports}
        used[fid] = hops_all
        gaps = [[f"{s}->{d}:{'/'.join(map(str, ports))}" for s, d, ports in opt
                 if not any((s, d, p) in rules for p in ports)] for opt in f["options"]]
        if all(gaps):
            ways = "  OR  ".join(", ".join(g) for g in gaps)
            notes.append(("FLOW", f"{fid} is broken ({f['name']}). Still needs: {ways}"))

    # 2. Does every rule have a reason?
    for r in rows:
        key = (r["from"], r["to"], int(r["port"]))
        if r["flow"] not in co["flows"]:
            notes.append(("RULE", f"{r['id']} cites flow '{r['flow'] or 'none'}', which does not exist. Who asked for it?"))
        elif key not in used[r["flow"]]:
            notes.append(("RULE", f"{r['id']} cites {r['flow']}, but {r['from']}->{r['to']}:{r['port']} is no part of that flow."))
        if not r["why"]:
            notes.append(("RULE", f"{r['id']} has no `why`. In a year, neither will you."))
        if r["from"] == "internet" and r["to"] != "cloud":
            notes.append(("EDGE", f"{r['id']} lets the internet open {r['to']}:{r['port']}. Say who authenticates that, and how."))

    # 3. Do the requirements agree with the policy, and cover it?
    reqs = read_csv(a.requirements, ["id", "threat", "from", "to", "port", "expect", "why"])
    tested, count, covered = set(), {"allow": 0, "deny": 0, "paper": 0}, set()
    for q in reqs:
        covered.add(q["threat"])
        if q["threat"] not in co["threats"] and q["threat"] != "-":
            notes.append(("REQ", f"{q['id']} cites threat '{q['threat']}'. Use T1-T6, or '-' for a flow that simply has to work."))
        if q["expect"] not in count:
            notes.append(("REQ", f"{q['id']}: `expect` is allow, deny or paper, not '{q['expect']}'."))
            continue
        if q["expect"] != "paper":
            if q["from"] not in co["zones"] or q["to"] not in co["zones"] or not (q["port"].isascii() and q["port"].isdigit()):
                notes.append(("REQ", f"{q['id']} is not testable: it needs two real zones and a port."))
                continue
            key = (q["from"], q["to"], int(q["port"]))
            tested.add(key)
            if (q["expect"] == "allow") != (key in rules):
                notes.append(("CLASH", f"{q['id']} says {q['expect']} {q['from']}->{q['to']}:{q['port']}; the policy does the opposite. One of them is wrong."))
        count[q["expect"]] += 1
    for t, v in co["threats"].items():
        if t not in covered:
            notes.append(("REQ", f"No requirement answers {t}: {v}."))
    if count["deny"] < 6:
        notes.append(("REQ", f"{count['deny']} deny requirement(s); write at least 6. Anybody can test what works."))
    for r in rows:
        if (r["from"], r["to"], int(r["port"])) not in tested:
            notes.append(("TEST", f"{r['id']} ({r['from']}->{r['to']}:{r['port']}) is allowed and no requirement tests it."))

    print(f"\n  {len(rows)} rules, default deny. Requirements: {count['allow']} allow, {count['deny']} deny, {count['paper']} on paper.\n")
    for kind, text in notes:
        print(f"    {kind:<6} {text}")
    if notes:
        print(f"\n  {len(notes)} finding(s). Fix them, or write down why you will not.\n")
        sys.exit(1)
    print("  No findings. The design agrees with itself. Whether it is any good is\n"
          "  the question you will be asked out loud.\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["brief", "asis", "blast", "check"])
    ap.add_argument("-p", "--policy", default="policy.csv")
    ap.add_argument("-r", "--requirements", default="requirements.csv")
    ap.add_argument("--zone", default="")
    ap.add_argument("--expect", type=int)
    ap.add_argument("--as-is", action="store_true")
    a = ap.parse_args()
    co = load_company()
    {"brief": lambda: cmd_brief(co), "asis": lambda: cmd_asis(co),
     "blast": lambda: cmd_blast(co, a), "check": lambda: cmd_check(co, a)}[a.command]()


if __name__ == "__main__":
    main()

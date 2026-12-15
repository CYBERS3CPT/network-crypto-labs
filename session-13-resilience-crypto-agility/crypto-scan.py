#!/usr/bin/env python3
"""crypto-scan.py — read a crypto inventory from a CSV and say, per row, how
broken it is today and how urgent a post-quantum move is. It reads the file;
the judgement is yours.

    ./crypto-scan.py inventory                         the whole file, as a table
    ./crypto-scan.py ladder                            how many rows on each rung
    ./crypto-scan.py status                            every row, with a verdict
    ./crypto-scan.py harvest                            the harvest-now targets, worst first
    ./crypto-scan.py plan --item hr-archive:at-rest --expect pq-first

    -i FILE    use another inventory (default: inventory.csv in the current
               directory, then the one next to this script)

Three things this script will not do:

  * Answer `plan` before you have committed to a prediction (--expect).
    Being told the bucket teaches nothing. Being wrong teaches a lot.
  * Rank by key size alone. A 256-bit curve is not weaker than a 2048-bit RSA
    key because 256 < 2048. Bits mean different things in different families,
    and a tool that forgot would send you to fix the wrong row first.
  * Call anything "secure" or "quantum-safe". It can tell you an algorithm is
    broken, deprecated, or recordable. Whether what is left is good enough is
    your call, and it is the call you are being trained for.

Two clocks, read together: how broken a thing is by today's computers, and how
long it must stay secret against tomorrow's. Python 3 standard library only.
"""
import argparse
import csv
import os
import sys

# Broken by today's computers. No quantum argument required for any of these.
BROKEN_ALG = {"MD5", "SHA1", "DES", "3DES", "RC4", "RC2"}
BROKEN_SIG = {"md5", "sha1"}
DEPRECATED_PROTO = {"SSLV3", "TLS1.0", "TLS1.1"}
# Undone by Shor: public-key key agreement and signatures.
PUBLIC_KEY = {"RSA", "DH", "ECDH", "ECDSA", "EC"}
# The line below which "harvest now, decrypt later" is worth an attacker's disk.
LONG_SECRECY = 10


def die(msg, code=2):
    print(msg, file=sys.stderr)
    sys.exit(code)


def load(path):
    if path is None:
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inventory.csv")
        path = "inventory.csv" if os.path.exists("inventory.csv") else here
    try:
        with open(path, newline="") as f:
            rows = list(csv.DictReader(f))
    except FileNotFoundError:
        die(f"No inventory at {path}. Use -i FILE, or run this from the session folder.")
    if not rows:
        die(f"{path} has a header and no rows. An empty inventory is not an achievement.")
    for r in rows:
        r["bits"] = int(r["bits"]) if r["bits"].isdigit() else 0
        r["secrecy"] = int(r["secrecy"]) if r["secrecy"].lstrip("-").isdigit() else 0
        r["id"] = f'{r["host"]}:{r["component"]}'
    return rows


# ── the two clocks ───────────────────────────────────────────────────────────

def how_broken(r):
    """'retire-now', 'deprecate' or 'keep', with one line of reasoning."""
    alg = r["algorithm"].upper()
    if r["sig"] in BROKEN_SIG:
        return "retire-now", f'{r["sig"].upper()} signature: collisions are practical'
    if alg in BROKEN_ALG:
        return "retire-now", f'{r["algorithm"]} is broken or far too small'
    if alg in ("RSA", "DH") and r["bits"] < 2048:
        return "retire-now", f'{r["algorithm"]} key is only {r["bits"]} bits'
    if alg in ("ECDSA", "ECDH", "EC") and r["bits"] < 256:
        return "retire-now", f'curve is only {r["bits"]} bits'
    if r["protocol"].upper() in DEPRECATED_PROTO:
        return "deprecate", f'{r["protocol"]} disallowed since RFC 8996 (2021); serve TLS 1.2+'
    return "keep", "fine against today's computers"


def harvest_risk(r):
    """Why this row is a harvest-now target, or None. Assumes 'keep'/'deprecate'."""
    if r["secrecy"] < LONG_SECRECY:
        return None
    alg = r["algorithm"].upper()
    if alg in PUBLIC_KEY:
        return f'secret for {r["secrecy"]}y over a Shor-breakable {r["algorithm"]} exchange'
    if alg == "AES" and r["bits"] <= 128:
        return f'secret for {r["secrecy"]}y and Grover halves AES-128; grow to AES-256'
    return None


def migration_bucket(r):
    """retire-now | pq-first | schedule, with a reason."""
    rung, why = how_broken(r)
    if rung in ("retire-now", "deprecate"):
        return "retire-now", why
    h = harvest_risk(r)
    if h:
        return "pq-first", h
    return "schedule", "healthy and short-lived; move once the standards settle in your stack"


# ── output helpers ───────────────────────────────────────────────────────────

def table(rows, indent="  "):
    w = [max(len(str(r[c])) for r in rows) for c in range(len(rows[0]))]
    for n, r in enumerate(rows):
        print(indent + "  ".join(str(v).ljust(w[c]) for c, v in enumerate(r)).rstrip())
        if n == 0:
            print(indent + "  ".join("─" * x for x in w))


def no_such_item(rows, wanted):
    die(f"No row called {wanted!r}. It is host:component, both from the file.\n"
        "A few that exist: " + ", ".join(sorted(r["id"] for r in rows)[:6]) + ", ...")


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_inventory(rows, a):
    head = ("host", "component", "algorithm", "bits", "sig", "protocol", "expiry", "secrecy")
    print()
    table([head] + [tuple(str(r[c]) for c in head) for r in rows])
    print(f"\n  {len(rows)} rows. A list, not a feeling. What each one protects is not in the file;\n"
          "  the 'secrecy' column is how many years someone decided it has to stay secret.\n")


def cmd_ladder(rows, a):
    order = ["retire-now", "deprecate", "keep"]
    counts = {k: 0 for k in order}
    for r in rows:
        counts[how_broken(r)[0]] += 1
    harvest = sum(1 for r in rows if how_broken(r)[0] != "retire-now" and harvest_risk(r))
    print("\n  By today's ladder, before quantum enters the room:\n")
    for k in order:
        print(f"    {k:<12} {counts[k]:>3}")
    print(f"\n  Of the {counts['keep'] + counts['deprecate']} not-yet-broken rows, "
          f"{harvest} are harvest-now targets:\n"
          "  healthy today, but recorded today and read later. See `harvest`.\n")


def cmd_status(rows, a):
    print()
    for r in sorted(rows, key=lambda r: (["retire-now", "deprecate", "keep"].index(how_broken(r)[0]), -r["secrecy"])):
        rung, why = how_broken(r)
        tag = {"retire-now": "RETIRE", "deprecate": "DEPREC", "keep": "keep  "}[rung]
        h = harvest_risk(r) if rung != "retire-now" else None
        flag = "  ⟵ harvest-now" if h else ""
        print(f"  [{tag}]  {r['id']:<28} {r['algorithm']}-{r['bits']}  {why}{flag}")
    print("\n  'keep' means not broken today. It does not mean secure, a word this script does\n"
          "  not use. The next column that matters is secrecy, and it is on the right of the file.\n")


def cmd_harvest(rows, a):
    hits = []
    for r in rows:
        if how_broken(r)[0] == "retire-now":
            continue
        h = harvest_risk(r)
        if h:
            hits.append((r["secrecy"], r, h))
    if not hits:
        print("\n  No harvest-now targets by this model. That is not the same as none.\n")
        return
    print("\n  Harvest now, decrypt later: healthy today, long-lived, and recordable.\n"
          "  Worst first, by the years they must stay secret.\n")
    for sec, r, why in sorted(hits, key=lambda x: -x[0]):
        print(f"  {sec:>3}y  {r['id']:<28} {r['algorithm']}-{r['bits']}  {why}")
    print("\n  Some of these are perfectly strong against today's computers. That is exactly\n"
          "  why they are here: strength is not the ranking. Exposure times secrecy is.\n")


def cmd_plan(rows, a):
    if a.expect is None:
        die("No --expect, no answer.\n\n"
            "Write your prediction in the log first, then pass it here:\n"
            "  --expect retire-now | pq-first | schedule\n"
            "Anyone can run a command. The prediction is the exercise.")
    match = [r for r in rows if r["id"] == a.item]
    if not match:
        no_such_item(rows, a.item)
    r = match[0]
    bucket, why = migration_bucket(r)
    print(f"\n  {r['id']}   {r['algorithm']}-{r['bits']}  sig={r['sig']}  proto={r['protocol']}  secrecy={r['secrecy']}y\n")
    print(f"  bucket     {bucket}")
    print(f"  because    {why}")
    right = (a.expect == bucket)
    print(f"  you said   {a.expect} — " + ("correct." if right else
          "the two clocks disagree with you. Write down which one you misread before moving on."))
    if bucket == "pq-first":
        print("\n  Moving it first does not mean it is broken. It means someone is recording it,\n"
              "  and the day the mathematics arrives is a day too late to start.")
    print()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-i", "--inventory", metavar="FILE")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("inventory", help="the whole file, as a table")
    sub.add_parser("ladder", help="how many rows on each rung")
    sub.add_parser("status", help="every row, with a verdict")
    sub.add_parser("harvest", help="the harvest-now targets, worst first")
    pl = sub.add_parser("plan", help="the migration bucket for one row (prediction first)")
    pl.add_argument("--item", required=True, metavar="HOST:COMPONENT")
    pl.add_argument("--expect", choices=["retire-now", "pq-first", "schedule"])
    a = p.parse_args()
    if not a.cmd:
        p.print_help()
        sys.exit(0)
    rows = load(a.inventory)
    {"inventory": cmd_inventory, "ladder": cmd_ladder, "status": cmd_status,
     "harvest": cmd_harvest, "plan": cmd_plan}[a.cmd](rows, a)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""make-flows.py — build flows.log: one hour of flow logs from the estate in
estate.json, in the classic fourteen-column format.

    ./make-flows.py                 writes flows.log next to this script
    ./make-flows.py -o other.log
    ./make-flows.py --seed 7        a different hour (the story stays the same)

Columns:
    version account interface srcaddr dstaddr srcport dstport protocol
    packets bytes start end action log-status

The same seed gives the same file on every machine. Read this script after the
exercise, not before: it is the one log source you will ever meet whose author
left a full confession next to it.

What is in the hour: a website doing its job, a bastion being found by the
internet, a database with more friends than it should have, and a visitor on
the guest Wi-Fi. What is not in the hour is the more interesting list, and the
README asks you for it.
"""
import argparse
import os
import random

ACCOUNT = "123456789012"
T0 = 1700000000          # an arbitrary second; only the differences matter
HOUR = 3600


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-o", "--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "flows.log"))
    p.add_argument("--seed", type=int, default=12)
    a = p.parse_args()
    rnd = random.Random(a.seed)
    rows = []

    def rec(eni, src, dst, sport, dport, packets, size, when, action="ACCEPT"):
        start = T0 + when
        rows.append((start, f"2 {ACCOUNT} {eni} {src} {dst} {sport} {dport} 6 {packets} {size} "
                            f"{start} {start + rnd.randint(40, 59)} {action} OK"))

    def both(eni, client, server, dport, when, up, down, action="ACCEPT"):
        """A conversation as the server's interface sees it: one record each way."""
        sport = rnd.randint(32768, 60999)
        rec(eni, client, server, sport, dport, max(4, up // 400), up, when, action)
        if action == "ACCEPT":
            rec(eni, server, client, dport, sport, max(4, down // 1200), down, when)

    def visitor():
        return f"{rnd.choice(['198.51.100', '192.0.2'])}.{rnd.randint(100, 240)}"

    # the website, doing its job
    for _ in range(130):
        t = rnd.randint(0, HOUR - 60)
        both("eni-0a01", visitor(), "10.20.1.10", 443, t, rnd.randint(900, 4000), rnd.randint(8000, 400000))
        web_eni, web_ip = rnd.choice([("eni-0w01", "10.20.10.11"), ("eni-0w02", "10.20.10.12")])
        both(web_eni, "10.20.1.10", web_ip, 8080, t, rnd.randint(900, 4000), rnd.randint(8000, 400000))
        if rnd.random() < 0.6:
            both("eni-0d01", web_ip, "10.20.20.5", 5432, t, rnd.randint(300, 2000), rnd.randint(1000, 60000))
    for _ in range(9):
        both("eni-0a01", visitor(), "10.20.1.10", 80, rnd.randint(0, HOUR - 60), 420, 380)

    # the bastion, found by the internet
    for port in (23, 80, 445, 3389, 8080, 5900):
        for _ in range(rnd.randint(1, 3)):
            both("eni-0a02", "192.0.2.66", "10.20.1.20", port, rnd.randint(300, 500), 60, 0, "REJECT")
    for n in range(46):
        both("eni-0a02", "192.0.2.66", "10.20.1.20", 22, 520 + n * 37 + rnd.randint(0, 9), rnd.randint(1500, 2200), rnd.randint(1800, 2600))
    for t in (410, 2890):
        both("eni-0a02", "198.51.100.50", "10.20.1.20", 22, t, rnd.randint(40000, 90000), rnd.randint(200000, 700000))

    # the database, and its unexpected friends
    for src in ("192.0.2.17", "198.51.100.9"):
        both("eni-0d01", src, "10.20.20.5", 5432, rnd.randint(200, 1500), 240, 310)
        both("eni-0d01", src, "10.20.20.5", 3306, rnd.randint(200, 1500), 60, 0, "REJECT")
    for n in range(6):
        both("eni-0d01", "192.0.2.99", "10.20.20.5", 5432, 1900 + n * 240, rnd.randint(4000, 9000),
             rnd.randint(70_000_000, 90_000_000))

    # the jump host, reached over the tunnel
    for t in (300, 1750):
        both("eni-0m01", "172.16.10.14", "10.20.30.5", 22, t, rnd.randint(30000, 60000), rnd.randint(90000, 300000))
    for t in (2400, 2460, 2520):
        both("eni-0m01", "172.16.99.23", "10.20.30.5", 22, t, rnd.randint(1500, 2500), rnd.randint(1800, 2600))

    # a quiet interface says so
    for t in (60, 1200, 3000):
        rows.append((T0 + t, f"2 {ACCOUNT} eni-0r01 - - - - - - - {T0 + t} {T0 + t + 59} - NODATA"))

    rows.sort()
    with open(a.out, "w") as f:
        f.write("\n".join(r for _, r in rows) + "\n")
    print(f"{a.out}: {len(rows)} records, one hour, seed {a.seed}.")
    print("Every record is true. Whether the hour was a good one is not in the file.")


if __name__ == "__main__":
    main()

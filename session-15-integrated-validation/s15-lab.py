#!/usr/bin/env python3
"""s15-lab.py — Atalaia Hotels, inside your Kali: nine zones, one firewall, and a
second bad Saturday.

  The story
    sudo ./s15-lab.py shift                 start the night, or read the current message again
    sudo ./s15-lab.py answer ...            each message says what it wants to hear
    sudo ./s15-lab.py hint                  three per step, one point each
    sudo ./s15-lab.py skip                  see the answer and move on, without the points
    sudo ./s15-lab.py score                 how the night is going
    sudo ./s15-lab.py shift --from 4        join, or rejoin, at step 4

  The tools
    sudo ./s15-lab.py status                the map, and which policy is loaded
    sudo ./s15-lab.py night                 replay last Saturday, step by step
    sudo ./s15-lab.py blast --zone Z --expect N   what a compromised zone can open (N is your guess)
    sudo ./s15-lab.py load policy.csv       replace the firewall policy (--as-is: the old one)
    sudo ./s15-lab.py test requirements.csv try every requirement
    sudo ./s15-lab.py drops                 what the firewall refused, per zone
    sudo ./s15-lab.py verify                check the controller's door log against jump01's signatures
    sudo ./s15-lab.py down                  demolish everything
    on <zone> <command>                     run a command "inside" a zone (or fw)

  For EXTRA.md, at home
    sudo ./s15-lab.py up                    the hotel, without the story
    sudo ./s15-lab.py free pms 443          stop one fake service, so you can run a real one
    sudo ./s15-lab.py sabotage              change one thing, silently
    sudo ./s15-lab.py reveal --guess "from to port"   what it was, once you commit
    sudo ./s15-lab.py heal                  services back, last loaded policy back

Nothing here touches your real network. Every zone is a Linux network
namespace; the cables are veth pairs. The company is fictional; the packets
are not. Python 3 standard library, plus ip, nft, tcpdump and openssl.
"""
import argparse
import csv
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import time

RUN = "/run/atalaia"
ON = "/usr/local/bin/on"
HERE = os.path.dirname(os.path.abspath(__file__))


def die(msg, code=2):
    print(msg, file=sys.stderr)
    sys.exit(code)


def sh(*cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode:
        die(f"This failed: {' '.join(cmd)}\n{r.stderr.strip()}")
    return r


def ns(zone, *cmd, **kw):
    return sh("ip", "netns", "exec", zone, *cmd, **kw)


def company():
    for d in (".", HERE):
        p = os.path.join(d, "atalaia.json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                return json.load(f)
    die("No atalaia.json here. Copy the whole session folder, not just the script.")


def is_up():
    return os.path.isdir(RUN)


def need_up():
    if not is_up():
        die("No hotel yet. Run: sudo ./s15-lab.py shift   (or `up`, for the hotel without the story)", 1)


def namespaces():
    return {line.split()[0] for line in sh("ip", "netns", "list").stdout.splitlines() if line.strip()}


# ── services ─────────────────────────────────────────────────────────────────

SERVICE = r'''
import datetime, socketserver, sys
zone, port, text = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(socketserver.BaseRequestHandler):
    def handle(self):
        with open(f"/run/atalaia/{zone}.log", "a") as f:
            f.write(f"{datetime.datetime.now():%H:%M:%S} {zone}:{port} connection from {self.client_address[0]}\n")
        self.request.settimeout(0.3)
        try: asked = self.request.recv(1024)
        except OSError: asked = b""
        body = f"{zone}:{port} - {text}\n".encode()
        if asked.startswith((b"GET ", b"HEAD ")):
            body = b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        try: self.request.sendall(body)
        except OSError: pass
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
S(("0.0.0.0", port), H).serve_forever()
'''


def pidfile(zone, port):
    return f"{RUN}/{zone}-{port}.pid"


def start_service(zone, port, text):
    p = subprocess.Popen(["ip", "netns", "exec", zone, sys.executable, f"{RUN}/service.py", zone, str(port), text],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, cwd="/")
    with open(pidfile(zone, port), "w") as f:
        f.write(str(p.pid))


def stop_service(zone, port):
    try:
        with open(pidfile(zone, port)) as f:
            os.kill(int(f.read()), signal.SIGTERM)
    except (FileNotFoundError, ProcessLookupError):
        return False
    os.unlink(pidfile(zone, port))
    return True


def start_all(co):
    for z, i in co["zones"].items():
        for p, text in i["services"].items():
            if not os.path.exists(pidfile(z, p)):
                start_service(z, p, text)
    time.sleep(1)


# ── the firewall ─────────────────────────────────────────────────────────────

def read_policy(path, co):
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(l for l in f if l.strip() and not l.startswith("#")))
    except FileNotFoundError:
        die(f"No {path} in this folder. Are you in ~/second-saturday?")
    out = []
    for r in rows:
        rid, src, dst, port = ((r.get(k) or "").strip() for k in ("id", "from", "to", "port"))
        if src not in co["zones"] or dst not in co["zones"] or src == dst or not (port.isascii() and port.isdigit() and 0 < int(port) < 65536):
            die(f"{rid or 'A row'} ({src} -> {dst}:{port}) is not a rule. Two different zones, one port, no `any`.")
        tag = "".join(c for c in rid if c.isalnum() or c in "-_")[:20] or "unnamed"
        out.append((tag, src, dst, int(port)))
    if not out:
        die(f"{path} has no rules in it.")
    return out


def as_is_policy(co):
    out = []
    for n, (src, dst, port) in enumerate(co["as_is"], 1):
        for z in co["zones"]:
            if z != src and dst in ("*", z):
                out.append((f"OLD{n:02d}", src, z, None if port == "*" else int(port)))
    return out


def apply_policy(rules, co):
    z = co["zones"]
    lines = ["flush ruleset", "table inet atalaia {", "  chain forward {",
             "    type filter hook forward priority 0; policy drop;",
             "    ct state established,related accept", "    ct state invalid drop"]
    for tag, src, dst, port in rules:
        what = f"tcp dport {port}" if port else "meta l4proto { tcp, icmp }"
        lines.append(f'    iifname "fw-{src}" oifname "fw-{dst}" ip saddr {z[src]["ip"]} ip daddr {z[dst]["ip"]} '
                     f'{what} ct state new counter accept comment "{tag}"')
    for zone in z:
        lines.append(f'    iifname "fw-{zone}" counter drop comment "DROP-{zone}"')
    lines += ["  }", "}"]
    with open(f"{RUN}/rules.nft", "w") as f:
        f.write("\n".join(lines) + "\n")
    ns("fw", "nft", "-f", f"{RUN}/rules.nft")
    # Forget old conversations, or yesterday's connections outlive today's policy.
    if shutil.which("conntrack"):
        ns("fw", "conntrack", "-F", check=False)


def set_label(text):
    with open(f"{RUN}/policy.label", "w") as f:
        f.write(text)


def label():
    with open(f"{RUN}/policy.label") as f:
        return f.read()


# ── trying doors ─────────────────────────────────────────────────────────────

PROBE = ("import socket,sys\n"
         "s=socket.socket(); s.settimeout(1.2)\n"
         "try: s.connect((sys.argv[1],int(sys.argv[2]))); print('OPEN')\n"
         "except ConnectionRefusedError: print('REFUSED')\n"
         "except (TimeoutError, socket.timeout): print('SILENCE')\n"
         "except OSError as e: print('ERROR')\n")


def probe_all(co, triples):
    """OPEN, REFUSED (the packet arrived, nobody home) or SILENCE, in parallel."""
    ps = [subprocess.Popen(["ip", "netns", "exec", s, sys.executable, "-c", PROBE, co["zones"][d]["ip"], str(p)],
                           stdout=subprocess.PIPE, text=True) for s, d, p in triples]
    return [p.communicate()[0].strip() for p in ps]


# ── commands ─────────────────────────────────────────────────────────────────

def build(co):
    if is_up():
        die("The hotel already exists. 'sudo ./s15-lab.py down' first if you want a fresh one.", 0)
    for t in ("ip", "nft", "tcpdump", "openssl"):
        if not shutil.which(t):
            die(f"Missing: {t}.  On Kali:  sudo apt install -y iproute2 nftables tcpdump openssl")
    clash = namespaces() & ({"fw"} | set(co["zones"]))
    if clash:
        die(f"Another lab is still standing ({', '.join(sorted(clash))}). Take it down first, e.g. sudo ./s4-lab.sh down")
    if os.path.exists(ON):
        die(f"{ON} already exists, from another lab. Take that lab down first, or remove the file if you know what it is.")
    os.makedirs(RUN, mode=0o755)
    with open(f"{RUN}/service.py", "w") as f:
        f.write(SERVICE)
    sh("ip", "netns", "add", "fw")
    sh("ip", "-n", "fw", "link", "set", "lo", "up")
    ns("fw", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    for z, i in co["zones"].items():
        gw = i["net"].rsplit(".", 1)[0] + ".1"
        sh("ip", "netns", "add", z)
        sh("ip", "link", "add", f"fw-{z}", "netns", "fw", "type", "veth", "peer", "name", "eth0", "netns", z)
        sh("ip", "-n", "fw", "addr", "add", f"{gw}/24", "dev", f"fw-{z}")
        sh("ip", "-n", "fw", "link", "set", f"fw-{z}", "up")
        sh("ip", "-n", z, "link", "set", "lo", "up")
        sh("ip", "-n", z, "addr", "add", f"{i['ip']}/24", "dev", "eth0")
        sh("ip", "-n", z, "link", "set", "eth0", "up")
        sh("ip", "-n", z, "route", "add", "default", "via", gw)
    with open(ON, "w") as f:
        f.write('#!/usr/bin/env bash\n# on <zone> <command...> — run a command inside one of the hotel\'s zones.\n'
                'if [[ $# -lt 2 ]]; then echo "usage: on <fw|' + "|".join(co["zones"]) + '> <command...>"; exit 1; fi\n'
                'z=$1; shift\nexec sudo ip netns exec "$z" "$@"\n')
    os.chmod(ON, 0o755)
    apply_policy(as_is_policy(co), co)
    set_label("as it is today (flat)")
    start_all(co)
    print("Atalaia Hotels is open for business. The firewall is the one they have today.\n")


def cmd_up(co, a):
    build(co)
    cmd_status(co, a)


def cmd_down(co, a):
    mine = {"fw"} | set(co["zones"])
    if not is_up():
        die("Nothing to demolish.", 0)
    for z in mine & namespaces():
        for pid in sh("ip", "netns", "pids", z, check=False).stdout.split():
            try:
                os.kill(int(pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
        sh("ip", "netns", "del", z, check=False)
    shutil.rmtree(RUN, ignore_errors=True)
    if os.path.exists(ON):
        os.unlink(ON)
    print("Hotel demolished. Your Kali is back to normal.")


def cmd_status(co, a):
    need_up()
    print("  zone      address         listens")
    for z, i in co["zones"].items():
        listening = [p for p in i["services"] if os.path.exists(pidfile(z, p))]
        print(f"  {z:<9} {i['ip']:<15} {', '.join(listening) or '-'}")
    print(f"\n  Every zone hangs off fw, on an interface called fw-<zone>.\n  Policy loaded: {label()}\n"
          "  Read it with:  on fw nft list ruleset\n")


def load_file(co, path):
    """Load a policy file, or the old flat policy when path is None. Returns (name, number of rules)."""
    if path is None:
        rules, name = as_is_policy(co), "as it is today (flat)"
    else:
        rules, name = read_policy(path, co), os.path.abspath(path)
    apply_policy(rules, co)
    shutil.copy(f"{RUN}/rules.nft", f"{RUN}/last-good.nft")
    set_label(name)
    if os.path.exists(f"{RUN}/sabotage.json"):
        os.unlink(f"{RUN}/sabotage.json")
    return name, len(rules)


def cmd_load(co, a):
    need_up()
    frozen("load", co)
    if not a.as_is and not a.args:
        die("Load what? A policy file, or --as-is.")
    name, n = load_file(co, None if a.as_is else a.args[0])
    print(f"Loaded: {name}. {n} allow rule(s), then drop.\nNothing has been proved yet. That is `test`.")


def read_requirements(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return [{k: (v or "").strip() for k, v in r.items() if isinstance(v, str) or v is None}
                for r in csv.DictReader(l for l in f if l.strip() and not l.startswith("#"))]


def evaluate(co, path):
    rows = read_requirements(path)
    live = [r for r in rows if r.get("expect") in ("allow", "deny")]
    paper = [r for r in rows if r.get("expect") == "paper"]
    odd = [r for r in rows if r not in live and r not in paper]
    for r in live:
        if r["from"] not in co["zones"] or r["to"] not in co["zones"] or not (r["port"].isascii() and r["port"].isdigit()):
            die(f"{r['id']} is not testable: it needs two real zones and a port.")
    if not live:
        die("Nothing here can be tested by a packet.")
    return live, paper, odd, probe_all(co, [(r["from"], r["to"], int(r["port"])) for r in live])


def cmd_test(co, a):
    need_up()
    path = a.args[0] if a.args else "requirements.csv"
    try:
        live, paper, odd, got = evaluate(co, path)
    except FileNotFoundError:
        die(f"No {path} in this folder. Are you in ~/second-saturday?")
    with open(f"{RUN}/requirements.path", "w") as f:
        f.write(os.path.abspath(path))
    print(f"\n  Policy: {label()}\n\n  {'id':<5} {'path':<24} {'expected':<9} {'observed':<9} verdict")
    print("  " + "-" * 64)
    good = 0
    for r, o in zip(live, got):
        if r["expect"] == "allow":
            v = "ok" if o == "OPEN" else ("ARRIVED, NOBODY HOME" if o == "REFUSED" else "BLOCKED")
        else:
            v = "ok" if o == "SILENCE" else ("ARRIVED ANYWAY" if o == "REFUSED" else "NOT BLOCKED")
        good += v == "ok"
        print(f"  {r['id']:<5} {r['from'] + ' -> ' + r['to'] + ':' + r['port']:<24} {r['expect']:<9} {o:<9} {v}")
    print(f"\n  {good} of {len(live)} as expected.{f' {len(paper)} on paper, which no packet can test.' if paper else ''}")
    for r in odd:
        print(f"  Skipped {r.get('id')}: expect is '{r.get('expect')}'.")
    if good == len(live):
        print("  Everything on the list behaves. The list only knows what somebody thought of.\n")
    else:
        print("  BLOCKED: it should work, and a rule is missing. NOT BLOCKED: a rule is letting it through.\n")


NIGHT = [("internet", "locks", 3389, "log in to the lock controller with the vendor's stolen password"),
         ("internet", "jump", 443, "try the same password on the remote-access gateway"),
         ("locks", "pms", 5432, "from the controller, open the PMS database: names, dates, ID records"),
         ("locks", "backup", 445, "from the controller, open the backup share, before encrypting anything"),
         ("locks", "desk", 3389, "from the controller, take over a reception PC"),
         ("locks", "internet", 443, "from the controller, send it all home")]


def cmd_night(co, a):
    need_up()
    got = probe_all(co, [n[:3] for n in NIGHT])
    print(f"\n  Saturday, 23:00. Policy: {label()}\n")
    for i, ((s, d, p, what), o) in enumerate(zip(NIGHT, got), 1):
        print(f"  {i}. {what}\n     {s} -> {d}:{p:<6} {o}")
    entry, after = got[0] == "OPEN", sum(o == "OPEN" for o in got[2:])
    print(f"\n  Way in from the internet to the controller: {'open' if entry else 'closed'}."
          f"\n  Doors open to somebody already ON the controller: {after} of {len(NIGHT) - 2}.")
    if got[1] == "OPEN":
        print("  The remote-access gateway answers, as it must. It wants more than a password.")
    print("  Steps 3 to 6 assume the attacker got in anyway. Plan for the night the first control fails.\n")


def cmd_blast(co, a):
    need_up()
    if a.zone not in co["zones"]:
        die(f"--zone must be one of: {', '.join(co['zones'])}")
    if a.expect is None:
        die("Guess first: --expect N. Any number will do. Being wrong is how you notice.")
    t = [(a.zone, z, int(p)) for z, i in co["zones"].items() if z != a.zone and i["inside"] for p in i["services"]]
    got = probe_all(co, t)
    hit = [f"{d}:{p}" for (_, d, p), o in zip(t, got) if o == "OPEN"]
    ghosts = [f"{d}:{p}" for (_, d, p), o in zip(t, got) if o == "REFUSED"]
    print(f"\n  From '{a.zone}', {len(t)} internal services tried. Policy: {label()}\n"
          f"    you expected  {a.expect}\n    measured      {len(hit)}   {', '.join(hit) or 'nothing'}")
    if ghosts:
        print(f"    refused       {len(ghosts)}   {', '.join(ghosts)}  (the firewall let it through; the service is down)")
    print("    " + ("Matches.\n" if len(hit) == a.expect else "Not what you expected. The explanation is worth more than the number.\n"))


def cmd_drops(co, a):
    need_up()
    data = json.loads(ns("fw", "nft", "-j", "list", "chain", "inet", "atalaia", "forward").stdout)
    print("\n  Dropped since the policy was loaded:\n")
    for item in data["nftables"]:
        r = item.get("rule", {})
        if r.get("comment", "").startswith("DROP-"):
            n = next(e["counter"]["packets"] for e in r["expr"] if "counter" in e)
            print(f"    from {r['comment'][5:]:<9} {n:>5} packets")
    print("\n  A zone that never talks to its neighbours and suddenly tries is the cheapest\n"
          "  alarm you will ever own.\n")


def cmd_free(co, a):
    need_up()
    frozen("free")
    if len(a.args) != 2 or a.args[0] not in co["zones"]:
        die("Usage: free <zone> <port>")
    if not stop_service(a.args[0], a.args[1]):
        die(f"Nothing of mine is listening on {a.args[0]}:{a.args[1]}.")
    print(f"{a.args[0]}:{a.args[1]} is free. Put something real there. 'heal' brings the fake one back.")


SABOTAGE = [("rule", "guest", "pms", 443), ("rule", "locks", "internet", 443), ("rule", "pay", "pms", 5432),
            ("block", "desk", "pms", 443), ("service", "internet", "cloud", 443)]
STORY = {"rule": "somebody added an allow rule, 'just for the weekend'",
         "block": "somebody inserted a drop above your allow rule",
         "service": "nobody touched the firewall. The service stopped, and the firewall got the blame"}


def cmd_sabotage(co, a):
    need_up()
    if shift_state() and shift_state()["step"] <= len(STEPS):
        die("Somebody is already sabotaging this shift. Finish it first.")
    if "flat" in label():
        die("Load your own policy first. Sabotaging a flat network is redundant.")
    if os.path.exists(f"{RUN}/sabotage.json"):
        die("There is one waiting already. Find it, or 'heal' and start again.")
    kind, src, dst, port = random.choice(SABOTAGE)
    if kind == "service":
        stop_service(dst, port)
    else:
        verdict = "accept" if kind == "rule" else "drop"
        z = co["zones"]
        ns("fw", "nft", "insert", "rule", "inet", "atalaia", "forward", "iifname", f"fw-{src}", "ip", "daddr",
           z[dst]["ip"], "tcp", "dport", str(port), verdict)
    with open(f"{RUN}/sabotage.json", "w") as f:
        json.dump([kind, src, dst, port], f)
    os.chmod(f"{RUN}/sabotage.json", 0o600)
    print("Done. One thing is different, and nobody filled in a change request.\n"
          "Find it with tests and captures. Yes, you have sudo and could read the ruleset.\n"
          "On the night, you would not know there was a reason to.")


def cmd_reveal(co, a):
    need_up()
    if not os.path.exists(f"{RUN}/sabotage.json"):
        die("Nothing has been sabotaged. If something is broken, that one is yours.")
    guess = a.guess.replace("->", " ").replace(":", " ").split()
    if len(guess) != 3:
        die('Accuse something first: --guess "from to port"')
    with open(f"{RUN}/sabotage.json") as f:
        kind, src, dst, port = json.load(f)
    print(f"\n  It was {src} -> {dst}:{port}: {STORY[kind]}.")
    print("  You had it.\n" if guess == [src, dst, str(port)] else "  You said " + " ".join(guess) + ".\n")
    print("  Now the real question: did a requirement of yours catch it, or did you go looking?\n"
          "  If no test failed, write the requirement that would have. Then 'heal'.\n")


def restore(co):
    if os.path.exists(f"{RUN}/last-good.nft"):
        ns("fw", "nft", "-f", f"{RUN}/last-good.nft")
    if os.path.exists(f"{RUN}/sabotage.json"):
        os.unlink(f"{RUN}/sabotage.json")
    start_all(co)


def cmd_heal(co, a):
    need_up()
    frozen("heal")
    restore(co)
    print("Services running, last loaded policy back in place.")


# ── the night shift ──────────────────────────────────────────────────────────
# Five steps, one story. Each accepted answer unlocks the next message.

SHIFT = f"{RUN}/shift.json"
FULL = 5   # points per step; a hint costs one, a skip costs all of them

TRAFFIC = r'''
import json, random, socket, sys, time
ip, port, low, high = json.loads(sys.stdin.read())
time.sleep(random.uniform(0, low))
while True:
    s = socket.socket(); s.settimeout(1.2)
    try:
        s.connect((ip, port)); s.recv(200)
    except OSError: pass
    s.close()
    time.sleep(random.uniform(low, high))
'''

HOTEL = [("desk", "pms", 443, 5, 9), ("internet", "cloud", 443, 6, 10), ("jump", "locks", 22, 6, 9)]
STRANGERS = [("internet", "locks", 3389, 9, 14), ("guest", "pms", 443, 11, 17)]
WAYS_OUT = [("cloud", 22), ("pay", 8080), ("backup", 22), ("pms", 22)]
WRONG, RIGHT = "P05,guest,pms,443", "P05,guest,internet,443"

STEPS = {
    1: ("20:30", "Handover", """
  A week ago, somebody walked into the hotel's network from the internet, got
  into the machine that controls the door locks, and cancelled every key card.
  212 guests slept in the bar.

  The day shift is putting its coat on. "It's all sorted," they say. Nobody has
  changed anything. Prove it: replay last Saturday, and measure what a guest's
  laptop can open inside the hotel.

    sudo ./s15-lab.py night
    sudo ./s15-lab.py blast --zone guest --expect 3""",
        "answer <doors open from the controller> <services a guest can open>"),
    2: ("20:45", "The new policy", """
  A consultant left you a firewall policy: a list of what is allowed. Everything
  else is dropped. They also left a list of tests. They did not run the tests.

  Load it, test it, and fix it. There is ONE mistake, in one line.

    sudo ./s15-lab.py load policy.csv
    sudo ./s15-lab.py test requirements.csv
    nano policy.csv""",
        "answer done"),
    3: ("21:05", "Somebody is knocking", """
  The new firewall works, and it is busy. An outsider is trying last week's
  door. A guest's laptop is being curious. Neither of them is news.

  But one of the hotel's OWN machines keeps knocking on a door it has no
  business with. Which machine, and which port?

    sudo ./s15-lab.py drops
    on fw tcpdump -nnq -i any 'tcp[tcpflags] == tcp-syn'
    sudo ./s15-lab.py status""",
        "answer <machine> <port>"),
    4: ("21:35", "Room 214", """
  The lock controller. So he never left; he has been in there all week.

  The phone rings. Room 214: "My door opened by itself. A while after nine. I
  was in the shower." The controller's log says the guest opened it, with their
  own card, G-8841.

  You now know what the controller's word is worth. Fortunately another machine,
  jump01, collects the door log every ten minutes and SIGNS each block. There
  should be twenty blocks, 01 to 20. You have both copies, in ./evidence:

    evidence/controller/    what the controller says today
    evidence/archive/       what jump01 collected at the time, and its signatures

    sudo ./s15-lab.py verify
    diff evidence/controller/block-NN.csv evidence/archive/block-NN.csv
    ls evidence/archive/*.csv

  Which block was changed? Which card really opened 214? Which block is missing?""",
        "answer <changed block> <real card> <missing block>"),
    5: ("22:00", "A new door", """
  While everybody was reading the log, somebody changed the firewall. The lock
  controller, which could open nothing at 21:05, can now open one door.

  Run the tests: they all pass. Nobody ever thought of testing that door.

    sudo ./s15-lab.py test requirements.csv
    sudo ./s15-lab.py blast --zone locks --expect 0

  Find it. Then, in this order: write the test that was missing, watch it FAIL,
  load the good policy again, and watch it pass.

    echo 'R90,locks,ZONE,PORT,deny,the door that opened tonight' >> requirements.csv""",
        "answer done"),
}

HINTS = {
    1: ["Run the two commands in the message. The --expect number is only your guess; it is allowed to be wrong.",
        "The first number is in the line 'Doors open to somebody already ON the controller', near the end of `night`.",
        "The second is the number next to 'measured', in blast."],
    2: ["Read the verdict column of the test. Two lines are not ok, and they are about the same people.",
        "Guests can open the hotel's booking system, and cannot open the internet. It should be the other way round.",
        "In policy.csv, line P05: the word in the `to` column is wrong. Fix it, save (Ctrl+O, Enter, Ctrl+X), load again, test again."],
    3: ["`drops` counts what the firewall refused, per zone. Run it twice, half a minute apart. Ignore internet and guest. Who else is climbing?",
        "In the capture, find the address of that machine on the left of the > sign. `status` tells you which address is which.",
        "The port is the last number of the address on the right of the > sign: in 10.40.30.30.443 it is 443."],
    4: ["`verify` marks one block as FAILED. That is the changed one.",
        "Use that number in the diff. Lines with < are the controller's version. Lines with > are what jump01 collected, and jump01 signed it.",
        "The missing block fails nothing, because it is not there. List the files and count from 01 to 20."],
    5: ["`blast` prints the open door as zone:port, next to 'measured'.",
        "In the echo line, replace ZONE and PORT with what blast showed you. Then run the test again: the new line must say NOT BLOCKED.",
        "Then: sudo ./s15-lab.py load policy.csv , and test once more. Everything ok? `answer done`."],
}


def shift_state():
    try:
        with open(SHIFT) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def save_shift(st):
    with open(SHIFT, "w") as f:
        json.dump(st, f)
    os.chmod(SHIFT, 0o600)


def frozen(what, co=None):
    st = shift_state()
    if not st or st["step"] not in (3, 4, 5):
        return
    if st["step"] == 5:
        if what == "load" and has_test(st):
            return
        die("Not yet. That would close the door before you have found it.\n"
            "Add its test to requirements.csv first, and watch it fail.")
    die(f"No `{what}` during this step. The firewall is fine, and you would be tidying away the evidence.")


def has_test(st):
    try:
        rows = read_requirements(requirements_path())
    except FileNotFoundError:
        return False
    return any((r.get("from"), r.get("to"), r.get("port"), r.get("expect")) == ("locks", st["door"][0], str(st["door"][1]), "deny")
               for r in rows)


def need_shift():
    need_up()
    st = shift_state()
    if not st:
        die("Nobody is on duty. Start with: sudo ./s15-lab.py shift")
    if st["step"] > len(STEPS):
        die("The shift is over. Go home. `down` when you are finished with the hotel.", 0)
    return st


def show_step(n):
    hour, title, text, form = STEPS[n]
    print(f"\n  ── {hour} · {title} " + "─" * max(4, 58 - len(title)) + f"\n{text}\n\n  When you know:  sudo ./s15-lab.py {form}\n"
          "  Stuck:          sudo ./s15-lab.py hint\n")


def stop_traffic():
    try:
        with open(f"{RUN}/traffic.pids") as f:
            pids = f.read().split()
    except FileNotFoundError:
        return
    for p in pids:
        try:
            os.kill(int(p), signal.SIGTERM)
        except ProcessLookupError:
            pass
    os.unlink(f"{RUN}/traffic.pids")


def start_traffic(co, rows):
    stop_traffic()
    pids = []
    for src, dst, port, low, high in rows:
        # The target goes in by stdin, so that `ps` does not tell the story before you do.
        p = subprocess.Popen(["ip", "netns", "exec", src, sys.executable, "-c", TRAFFIC], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, cwd="/", text=True)
        p.stdin.write(json.dumps([co["zones"][dst]["ip"], int(port), low, high]))
        p.stdin.close()
        pids.append(str(p.pid))
    with open(f"{RUN}/traffic.pids", "w") as f:
        f.write(" ".join(pids))


def make_evidence():
    """Twenty ten-minute blocks from 18:10. One is edited on the controller, one is gone from both copies."""
    if os.path.exists("evidence"):
        os.rename("evidence", time.strftime("evidence-old-%Y%m%d-%H%M%S"))
    edited, missing = random.choice((19, 20)), random.randint(14, 18)
    master = f"M-{random.randint(2, 97):04d}"
    for d in ("evidence/controller", "evidence/archive"):
        os.makedirs(d)
    cards = {room: f"G-{random.randint(8000, 9899)}" for room in random.sample(range(201, 240), 14) if room != 214}
    cards[214] = "G-8841"
    key = f"{RUN}/archive.key"
    sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", key)
    sh("openssl", "pkey", "-in", key, "-pubout", "-out", "evidence/archive.pub")
    for n in range(1, 21):
        if n == missing:
            continue
        start = 18 * 3600 + 600 + (n - 1) * 600
        rows = []
        for _ in range(random.randint(2, 5)):
            room = random.choice([r for r in cards if r != 214])
            rows.append((start + random.randint(0, 560), room, cards[room], "opened"))
        if n == 11:
            rows.append((start + 247, 214, cards[214], "opened"))
        if n == edited:
            t = start + random.randint(60, 500)
            rows += [(t, 214, master, "opened"), (t + 46, 214, master, "closed")]
        text = "time,door,card,event\n" + "".join(
            f"{t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d},{room},{card},{what}\n" for t, room, card, what in sorted(rows))
        a = f"evidence/archive/block-{n:02d}"
        with open(a + ".csv", "w") as f:
            f.write(text)
        sh("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", a + ".csv", "-out", a + ".sig")
        with open(f"evidence/controller/block-{n:02d}.csv", "w") as f:
            f.write(text.replace(master, cards[214]))
    os.unlink(key)
    uid, gid = int(os.environ.get("SUDO_UID", 0)), int(os.environ.get("SUDO_GID", 0))
    for root, _, files in os.walk("evidence"):
        for p in [root] + [os.path.join(root, f) for f in files]:
            os.chown(p, uid, gid)
    return [str(edited), master, str(missing)]


def requirements_path():
    try:
        with open(f"{RUN}/requirements.path") as f:
            return f.read()
    except FileNotFoundError:
        return os.path.abspath("requirements.csv")


def prepare(co, st, n):
    """Arrange the hotel for step n, and write down what the right answer will be."""
    if n == 1:
        apply_policy(as_is_policy(co), co)
        set_label("as it is today (flat)")
        start_all(co)
    elif n == 3:
        st["knock"] = list(random.choice([("pms", 5432), ("backup", 445), ("desk", 3389)]))
        ns("fw", "nft", "-f", f"{RUN}/rules.nft")   # my own checks knocked on every door; start counting from zero
        start_traffic(co, HOTEL + STRANGERS + [("locks", *st["knock"], 3, 6)])
    elif n == 4:
        st["evidence"] = make_evidence()
    elif n == 5:
        # A way out that the current policy denies and, if possible, that no test mentions.
        shut = [w for w, o in zip(WAYS_OUT, probe_all(co, [("locks", *w) for w in WAYS_OUT])) if o == "SILENCE"]
        try:
            known = {(r.get("to"), r.get("port")) for r in read_requirements(requirements_path()) if r.get("from") == "locks"}
        except FileNotFoundError:
            known = set()
        if not shut:
            die("The controller can already open every door I had in mind. Load the good policy.csv and try again.")
        dst, port = random.choice([w for w in shut if (w[0], str(w[1])) not in known] or shut)
        st["door"] = [dst, port]
        ns("fw", "nft", "insert", "rule", "inet", "atalaia", "forward", "iifname", "fw-locks",
           "ip", "daddr", co["zones"][dst]["ip"], "tcp", "dport", str(port), "accept")
        start_traffic(co, HOTEL + STRANGERS + [("locks", *st["knock"], 5, 9), ("locks", dst, port, 4, 7)])


def problems_with_policy(co):
    if "flat" in label():
        return ["The firewall is still last week's. Load policy.csv first."]
    out = []
    path = requirements_path()
    try:
        live, _, _, got = evaluate(co, path)
    except FileNotFoundError:
        return [f"No {path}."]
    bad = [r["id"] for r, o in zip(live, got) if o != {"allow": "OPEN", "deny": "SILENCE"}[r["expect"]]]
    if bad:
        out.append(f"Tests not ok: {', '.join(bad)}.")
    n = probe_all(co, [x[:3] for x in NIGHT])
    if n[0] != "SILENCE":
        out.append("The controller still answers the internet. That was the whole of last Saturday.")
    if "OPEN" in n[2:] or "REFUSED" in n[2:]:
        out.append("From the controller, at least one of `night`'s doors still opens.")
    guest = [("guest", z, int(p)) for z, i in co["zones"].items() if i["inside"] and z != "guest" for p in i["services"]]
    if any(o != "SILENCE" for o in probe_all(co, guest)):
        out.append("A guest can still reach something inside the hotel.")
    hops = sorted({(s, d, p) for f in co["flows"].values() for opt in f["options"] for s, d, ports in opt for p in ports})
    up = {h for h, o in zip(hops, probe_all(co, hops)) if o == "OPEN"}
    for fid, f in co["flows"].items():
        if not any(all(any((s, d, p) in up for p in ports) for s, d, ports in opt) for opt in f["options"]):
            out.append(f"{fid} is broken: {f['name'].lower()}. Somebody will phone.")
    return out


def problems_with_fix(co, st):
    if not has_test(st):
        return [f"No line in {requirements_path()} would notice that door opening again."]
    out = []
    if probe_all(co, [("locks", *st["door"])]) != ["SILENCE"]:
        out.append("The new door is still open. Load the good policy again.")
    live, _, _, got = evaluate(co, requirements_path())
    bad = [r["id"] for r, o in zip(live, got) if o != {"allow": "OPEN", "deny": "SILENCE"}[r["expect"]]]
    if bad:
        out.append(f"Tests not ok: {', '.join(bad)}.")
    return out


def judge(co, st, args):
    """Return (accepted, what to say)."""
    n = st["step"]
    said = [x.strip().lower() for a in args for x in a.replace("->", " ").replace(":", " ").split()]
    if n == 1:
        doors = sum(o == "OPEN" for o in probe_all(co, [x[:3] for x in NIGHT[2:]]))
        t = [("guest", z, int(p)) for z, i in co["zones"].items() if z != "guest" and i["inside"] for p in i["services"]]
        reach = sum(o == "OPEN" for o in probe_all(co, t))
        return said == [str(doors), str(reach)], ["Two numbers: the doors in `night`, then the 'measured' in blast."]
    if n in (2, 5):
        if said != ["done"]:
            return False, ["The answer here is `done`. I will check."]
        bad = problems_with_policy(co) if n == 2 else problems_with_fix(co, st)
        return not bad, bad
    if n == 3:
        if len(said) == 3:              # "locks pms 5432" says the same thing, and more
            said = [said[0], said[2]] if said[1] == st["knock"][0] else said
        if len(said) != 2:
            return False, ["Two things: the machine, by the name `status` gives it, and the port."]
        if said[0] in ("internet", "guest"):
            return False, ["That one is a stranger, and expected. Look for a machine the hotel OWNS."]
        if said[0] in ("fw", *co["zones"]) and said[0] != "locks":
            return False, ["Not that one. It is doing its job. Whose packets go In and never Out?"]
        if said[0] != "locks":
            return False, ["I need the machine's name, not its address. `status` has both."]
        return said[1] == str(st["knock"][1]), ["Right machine, wrong port. Read the end of the address on the right of the > sign."]
    if len(said) != 3:
        return False, ["Three things: changed block, real card, missing block."]
    want = st["evidence"]
    got = [said[0].replace("block-", "").lstrip("0"), said[1].upper(), said[2].replace("block-", "").lstrip("0")]
    names = ("The changed block", "The card", "The missing block")
    return got == want, [f"{w} is not right." for w, g, x in zip(names, got, want) if g != x]


def advance(co, st, points):
    n = st["step"]
    st["log"].append([n, points, st["hints"], st["wrong"], int(time.time() - st["since"])])
    st.update(step=n + 1, hints=0, wrong=0, since=time.time())
    if n < len(STEPS):
        prepare(co, st, n + 1)
    save_shift(st)
    if n < len(STEPS):
        show_step(n + 1)
    else:
        stop_traffic()
        cmd_score(co, None)
        print("""  ── 22:20 · The director is on the phone ────────────────────────────

  Three sentences, in the chat, for somebody who runs hotels and not networks:

    1. What we found.
    2. What we fixed, and how we know.
    3. What is still wrong, and what you need to decide.

  They will ask: "So are we secure now?" You may not say yes. You may not say no.
""")


def cmd_shift(co, a):
    st = shift_state() if is_up() else None
    if st and a.start is None:
        if st["step"] > len(STEPS):
            return cmd_score(co, a)
        return show_step(st["step"])
    first = a.start or 1
    if first not in STEPS:
        die(f"--from takes a step, 1 to {len(STEPS)}.")
    if not is_up():
        build(co)
    stop_traffic()
    st = {"step": 1, "hints": 0, "wrong": 0, "since": time.time(), "log": []}
    for n in range(1, first + 1):
        prepare(co, st, n)
        if n < first:
            forced(co, n)
            st["log"].append([n, 0, 0, 0, 0])
    st.update(step=first, since=time.time())
    save_shift(st)
    show_step(first)


def forced(co, n):
    """Leave the hotel as step n should have left it, when nobody did step n."""
    if n == 2:
        if not os.path.exists("policy.csv"):
            die("No policy.csv in this folder. Are you in ~/second-saturday?")
        with open("policy.csv", encoding="utf-8-sig") as f:
            text = f.read()
        if WRONG in text:
            with open("policy.csv", "w", encoding="utf-8") as f:
                f.write(text.replace(WRONG, RIGHT))
            print("  Line P05 of policy.csv sent guests to the pms. It now says internet.")
        load_file(co, "policy.csv")
        bad = problems_with_policy(co)
        if bad:
            die("Your policy.csv has other problems: " + " ".join(bad) + "\nCopy a fresh one from the session folder and try again.")


def cmd_answer(co, a):
    st = need_shift()
    ok, why = judge(co, st, a.args)
    if not ok:
        st["wrong"] += 1
        save_shift(st)
        print("\n  Not yet.\n" + "".join(f"    - {w}\n" for w in why))
        sys.exit(1)
    points = max(0, FULL - st["hints"])
    print(f"\n  Accepted. {points} of {FULL} points.")
    if st["step"] == 5:
        print("  It was a colleague, 'just for the weekend'. It usually is.")
    advance(co, st, points)


def cmd_hint(co, a):
    st = need_shift()
    if st["hints"] >= len(HINTS[st["step"]]):
        die("No hints left for this step. `skip` moves the night along, and costs what the step was worth.")
    print(f"\n  Hint {st['hints'] + 1} of {len(HINTS[st['step']])}: {HINTS[st['step']][st['hints']]}\n")
    st["hints"] += 1
    save_shift(st)


def cmd_skip(co, a):
    st = need_shift()
    n = st["step"]
    print("\n  The night does not wait. No points for this one.")
    if n == 1:
        print("  4 doors, and 14 services.")
    elif n == 3:
        print(f"  It was locks, knocking on {st['knock'][0]}, port {st['knock'][1]}.")
    elif n == 4:
        print("  Block {0} was changed, the card was {1}, and block {2} is missing.".format(*st["evidence"]))
    elif n == 5:
        print(f"  The new door was locks -> {st['door'][0]}:{st['door'][1]}. I have closed it.")
        restore(co)
    forced(co, n)
    advance(co, st, 0)


def cmd_score(co, a):
    need_up()
    st = shift_state()
    if not st:
        die("Nobody is on duty. Start with: sudo ./s15-lab.py shift")
    print("\n  step                               points  hints  misses  minutes\n  " + "-" * 65)
    for n, pts, hints, wrong, secs in st["log"]:
        print(f"  {STEPS[n][0]}  {STEPS[n][1]:<27} {pts:>5}  {hints:>5}  {wrong:>6}  {secs / 60:>7.0f}")
    print(f"\n  {sum(x[1] for x in st['log'])} of {FULL * len(STEPS)}. A miss is free. A hint is one point. Honesty was included.\n")


def cmd_verify(co, a):
    if not os.path.isdir("evidence"):
        die("No evidence here yet. It arrives at 21:35, in the folder where you started the shift.")
    print("\n  The controller's copy of each block, against jump01's signature:\n")
    names = sorted(f[:-4] for f in os.listdir("evidence/controller") if f.endswith(".csv"))
    failed = 0
    for b in names:
        ok = sh("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "evidence/archive.pub",
                "-in", f"evidence/controller/{b}.csv", "-sigfile", f"evidence/archive/{b}.sig", check=False).returncode == 0
        failed += not ok
        print(f"    {b}   {'ok' if ok else 'FAILED   this is not what jump01 signed'}")
    print(f"\n  {len(names)} blocks checked, {failed} failed. For each one I ran:\n"
          "    openssl pkeyutl -verify -rawin -pubin -inkey evidence/archive.pub \\\n"
          "      -in evidence/controller/block-01.csv -sigfile evidence/archive/block-01.sig\n")


def main():
    cmds = {k[4:]: v for k, v in globals().items() if k.startswith("cmd_")}
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=cmds)
    ap.add_argument("args", nargs="*")
    ap.add_argument("--from", dest="start", type=int, metavar="STEP")
    ap.add_argument("--as-is", action="store_true")
    ap.add_argument("--zone", default="")
    ap.add_argument("--expect", type=int)
    ap.add_argument("--guess", default="")
    a = ap.parse_args()
    if os.geteuid() != 0:
        die("Run me with sudo. Namespaces are a root thing.", 1)
    cmds[a.command](company(), a)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""cloud-reach.py — read a cloud estate from a JSON file and answer, layer by
layer, whether a packet can get from A to B.

    ./cloud-reach.py map                                   subnets, instances, on-prem networks
    ./cloud-reach.py rules                                 every security group, every rule
    ./cloud-reach.py reach --from internet --to lb-1 --port 443 --expect yes
    ./cloud-reach.py exposed                               what the internet can reach
    ./cloud-reach.py exposed --from onprem                 what the on-prem networks can reach
    ./cloud-reach.py roles                                 what each instance is holding
    ./cloud-reach.py storage                               buckets, policies, and the path to them

    -e FILE    use another estate (default: estate.json in the current
               directory, then the one next to this script)

Sources for `reach`: `internet`, an instance name, `onprem:NAME`, or an IP
address. Destinations: an instance name, or `internet`.

Three things this script will not do:

  * Answer `reach` before you have committed to a prediction (--expect).
    Being told the answer teaches nothing. Being wrong teaches a lot.
  * Call a subnet private because somebody named it "private". It reads the
    route table. So does the provider.
  * Call anything "secure". It can tell you a packet arrives. Whether it
    should is your job, and it is the job you are being trained for.

The model: one VPC, route tables, stateful security groups, default network
ACLs (allow everything), TCP only. Python 3 standard library, nothing else.
"""
import argparse
import ipaddress
import json
import os
import sys

RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
SOMEWHERE = ipaddress.ip_address("192.0.2.1")      # stands for "an address on the internet"


def die(msg, code=2):
    print(msg, file=sys.stderr)
    sys.exit(code)


def load(path):
    if path is None:
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "estate.json")
        path = "estate.json" if os.path.exists("estate.json") else here
    try:
        with open(path) as f:
            e = json.load(f)
    except FileNotFoundError:
        die(f"No estate at {path}. Use -e FILE, or run this from the session folder.")
    except json.JSONDecodeError as err:
        die(f"{path} is not valid JSON any more: {err}\n"
            "A missing comma, usually. The cloud console would not have let you save it either.")
    e["_path"] = path
    return e


# ── the three questions every layer asks ─────────────────────────────────────

def route(e, subnet, ip):
    """Longest-prefix match of ip in the subnet's route table -> (target, dest) or (None, None)."""
    best = None
    for r in e["route_tables"][e["subnets"][subnet]["route_table"]]:
        net = ipaddress.ip_network(r["dest"])
        if ip in net and (best is None or net.prefixlen > best[1].prefixlen):
            best = (r["target"], net)
    return (best[0], str(best[1])) if best else (None, None)


def ports_match(spec, port):
    if spec == "all":
        return True
    lo, _, hi = str(spec).partition("-")
    return int(lo) <= port <= int(hi or lo)


def sg_match(e, sgs, direction, peer_ip, peer_sgs, port):
    """First rule in any of `sgs` that lets this peer through, as text. None if no rule does."""
    key = "source" if direction == "inbound" else "dest"
    for name in sgs:
        for r in e["security_groups"][name][direction]:
            if r["proto"] not in ("tcp", "all") or not ports_match(r["ports"], port):
                continue
            peer = r[key]
            if peer in e["security_groups"]:
                hit = peer in peer_sgs
            else:
                hit = peer_ip in ipaddress.ip_network(peer)
            if hit:
                what = "all traffic" if r["proto"] == "all" else f"tcp/{r['ports']}"
                word = "from" if direction == "inbound" else "to"
                note = f'   ("{r["note"]}")' if r.get("note") else ""
                return f"{name}: {what} {word} {peer}{note}"
    return None


# ── who is talking ───────────────────────────────────────────────────────────

def endpoint(e, text):
    """Turn 'internet', 'web-1', 'onprem:office' or an IP into a dict."""
    inst = e["instances"]
    if text == "internet":
        return {"kind": "internet", "ip": SOMEWHERE, "sgs": [], "label": "the internet (any public address)"}
    if text in inst:
        i = inst[text]
        return {"kind": "instance", "name": text, "ip": ipaddress.ip_address(i["private_ip"]),
                "sgs": i["sgs"], "subnet": i["subnet"], "public_ip": i["public_ip"],
                "label": f"{text} ({i['private_ip']}, subnet {i['subnet']})"}
    if text.startswith("onprem:"):
        for n in e["onprem"]:
            if n["name"] == text[7:]:
                net = ipaddress.ip_network(n["cidr"])
                return {"kind": "onprem", "name": n["name"], "ip": net[23], "sgs": [],
                        "via_vpn": n["via_vpn"], "label": f"on-prem {n['name']} ({n['cidr']})"}
        die(f"No on-prem network called {text[7:]!r}. Known: " + ", ".join(n["name"] for n in e["onprem"]))
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        die(f"{text!r} is not `internet`, an instance, `onprem:NAME` or an IP address.\n"
            "Instances: " + ", ".join(inst))
    for name, i in inst.items():
        if ip in (ipaddress.ip_address(i["private_ip"]),) or (i["public_ip"] and str(ip) == i["public_ip"]):
            return endpoint(e, name)
    if ip in ipaddress.ip_network(e["vpc"]["cidr"]):
        die(f"{ip} is inside the VPC but no instance has it. Packets from nobody are hard to reason about.")
    for n in e["onprem"]:
        if ip in ipaddress.ip_network(n["cidr"]):
            return {"kind": "onprem", "name": n["name"], "ip": ip, "sgs": [], "via_vpn": n["via_vpn"],
                    "label": f"{ip} (on-prem {n['name']})"}
    return {"kind": "internet", "ip": ip, "sgs": [], "label": f"{ip} (on the internet)"}


# ── reach ────────────────────────────────────────────────────────────────────

def layers(e, src, dst, port):
    """Evaluate every layer, even after one fails: 'the SG would have let it in' is a finding."""
    out = []

    def add(name, ok, text):
        out.append((name, ok, text))

    if dst["kind"] == "internet":
        if src["kind"] != "instance":
            die("Only an instance can be the source when the destination is the internet.")
        target, dest = route(e, src["subnet"], dst["ip"])
        if target == "igw" and src["public_ip"]:
            add("route out", True, f"{dest} → igw, and it has a public address ({src['public_ip']}) to be seen as")
        elif target == "igw":
            add("route out", False, f"{dest} → igw, but no public address: packets leave, replies have nowhere to come back to")
        elif target == "nat":
            add("route out", True, f"{dest} → nat: leaves with the NAT gateway's address, outbound only")
        else:
            add("route out", False, "no route to the internet in this subnet's route table")
        m = sg_match(e, src["sgs"], "outbound", dst["ip"], [], port)
        add("sg outbound", bool(m), m or f"no outbound rule in {', '.join(src['sgs'])} allows tcp/{port}")
        return out

    if dst["kind"] != "instance":
        die("The destination has to be an instance, or `internet`.")

    # 1. is there an address to aim at
    if src["kind"] == "internet":
        if dst["public_ip"]:
            add("address", True, f"public address {dst['public_ip']}")
        else:
            add("address", False, "no public address: the internet has nothing to aim at")
    else:
        add("address", True, f"private address {dst['ip']}")

    # 2. the way there
    if src["kind"] == "instance":
        target, dest = route(e, src["subnet"], dst["ip"])
        add("route there", target == "local", f"{dest} → {target} (same VPC)")
    elif src["kind"] == "onprem":
        add("route there", src["via_vpn"],
            "the on-prem router sends the VPC range into the tunnel" if src["via_vpn"]
            else "the on-prem router has no route to the VPC for this network")
    else:
        add("route there", True, "the internet routes to public addresses; that is its whole job")

    # 3. the way back, from the destination's subnet
    target, dest = route(e, dst["subnet"], src["ip"])
    rt = e["subnets"][dst["subnet"]]["route_table"]
    if src["kind"] == "instance":
        add("route back", target == "local", f"{rt}: {dest} → {target}")
    elif src["kind"] == "onprem":
        if target == "vpn":
            add("route back", True, f"{rt}: {dest} → vpn")
        else:
            add("route back", False, f"{rt}: replies to {src['ip']} match {dest} → {target}, "
                                     "which is not the tunnel. A private address does not survive that trip")
    else:
        if target == "igw":
            add("route back", True, f"{rt}: {dest} → igw")
        elif target == "nat":
            add("route back", False, f"{rt}: {dest} → nat. Replies would leave with another address; "
                                     "the connection never completes")
        else:
            add("route back", False, f"{rt}: no route back to the internet")

    # 4. and 5. the security groups, both ends
    if src["kind"] == "instance":
        m = sg_match(e, src["sgs"], "outbound", dst["ip"], dst["sgs"], port)
        add("sg outbound", bool(m), m or f"no outbound rule in {', '.join(src['sgs'])} allows tcp/{port}")
    m = sg_match(e, dst["sgs"], "inbound", src["ip"], src["sgs"], port)
    add("sg inbound", bool(m), m or f"no inbound rule in {', '.join(dst['sgs'])} allows tcp/{port} from here")
    return out


def cmd_reach(e, a):
    if a.expect is None:
        die("No --expect, no answer.\n\n"
            "Write your prediction in the log first, then pass it here: --expect yes or --expect no.\n"
            "Anyone can run a command. The prediction is the exercise.")
    src, dst = endpoint(e, a.src), endpoint(e, a.dst)
    ls = layers(e, src, dst, a.port)
    ok = all(l[1] for l in ls)
    print(f"\n  from   {src['label']}\n  to     {dst['label']}   tcp/{a.port}\n")
    for name, good, text in ls:
        print(f"  [{'ok' if good else 'NO'}]  {name:<12} {text}")
    print(f"\n  verdict    {'REACHABLE' if ok else 'NOT REACHABLE'}")
    right = (a.expect == "yes") == ok
    print(f"  you said   {a.expect} — " + ("correct." if right else
          "the estate disagrees. Write down which layer surprised you before you move on."))
    blocked = [l for l in ls if not l[1]]
    if len(blocked) == 1 and len(ls) > 1:
        print(f"\n  One layer stands between these two: {blocked[0][0]}. One change, by one person, on one Friday.")
    if ok:
        print("\n  Reachable means a packet arrives. Whether it should is not something a script knows.")
    print()


# ── exposed ──────────────────────────────────────────────────────────────────

def is_external(cidr):
    net = ipaddress.ip_network(cidr)
    return not any(net.subnet_of(p) for p in RFC1918)


def cmd_exposed(e, a):
    rows = []
    if a.src == "internet":
        print("\n  Reachable from the internet: a public address, a route back through the\n"
              "  internet gateway, and an inbound rule whose source is outside the private ranges.\n")
        for name, i in e["instances"].items():
            target, _ = route(e, i["subnet"], SOMEWHERE)
            if not i["public_ip"] or target != "igw":
                continue
            for sg in i["sgs"]:
                for r in e["security_groups"][sg]["inbound"]:
                    if r["source"] not in e["security_groups"] and is_external(r["source"]):
                        rows.append((name, i["public_ip"], f"{r['proto']}/{r['ports']}", r["source"], sg, r.get("note", "")))
        head = ("instance", "public address", "port", "open to", "rule in", "the rule's own excuse")
    else:
        print("\n  Reachable from on-premises: a route back into the tunnel, and an inbound rule\n"
              "  whose source range covers the on-prem network.\n")
        for n in e["onprem"]:
            net = ipaddress.ip_network(n["cidr"])
            for name, i in e["instances"].items():
                target, _ = route(e, i["subnet"], net[23])
                if not n["via_vpn"] or target != "vpn":
                    continue
                for sg in i["sgs"]:
                    for r in e["security_groups"][sg]["inbound"]:
                        if r["source"] not in e["security_groups"] and net.subnet_of(ipaddress.ip_network(r["source"])):
                            rows.append((n["name"], name, f"{r['proto']}/{r['ports']}", r["source"], sg, r.get("note", "")))
        head = ("on-prem network", "instance", "port", "rule source", "rule in", "the rule's own excuse")
    if not rows:
        print("  Nothing, by this model.\n\n"
              "  That is not the same as secure. The model knows routes and security groups.\n"
              "  It does not know your storage policies, your roles, or what gets deployed on Friday.\n")
        return
    table([head] + rows)
    print(f"\n  {len(rows)} open door(s). The script lists them. Which ones are findings is your call,\n"
          "  and \"all of them\" is as lazy an answer as \"none\".\n")


# ── map, rules, roles, storage ───────────────────────────────────────────────

def table(rows, indent="  "):
    w = [max(len(str(r[c])) for r in rows) for c in range(len(rows[0]))]
    for n, r in enumerate(rows):
        print(indent + "  ".join(str(v).ljust(w[c]) for c, v in enumerate(r)).rstrip())
        if n == 0:
            print(indent + "  ".join("─" * x for x in w))


def cmd_map(e, a):
    print(f"\n  {e['vpc']['name']}  {e['vpc']['cidr']}   (from {e['_path']})\n")
    rows = [("subnet", "range", "route table", "default route", "so it is")]
    notes = []
    for name, s in e["subnets"].items():
        target, _ = route(e, name, SOMEWHERE)
        kind = {"igw": "PUBLIC", "nat": "private, outbound through NAT", None: "isolated"}.get(target, target)
        rows.append((name, s["cidr"], s["route_table"], f"→ {target}" if target else "none", kind))
        if ("priv" in name and target == "igw") or ("pub" in name and target != "igw"):
            notes.append(f"  {name}: the name and the route table disagree. The route table wins. It always wins.")
    table(rows)
    if notes:
        print("\n" + "\n".join(notes))
    print()
    rows = [("instance", "subnet", "private", "public", "security groups", "role")]
    for name, i in e["instances"].items():
        rows.append((name, i["subnet"], i["private_ip"], i["public_ip"] or "—", ", ".join(i["sgs"]), i["role"] or "—"))
    table(rows)
    print()
    rows = [("on-prem network", "range", "routed into the VPN", "what lives there")]
    for n in e["onprem"]:
        rows.append((n["name"], n["cidr"], "yes" if n["via_vpn"] else "no", n.get("note", "")))
    table(rows)
    print()


def cmd_rules(e, a):
    for name, sg in e["security_groups"].items():
        users = [n for n, i in e["instances"].items() if name in i["sgs"]]
        print(f"\n  {name}   used by: {', '.join(users) or 'nobody (why does it exist?)'}")
        for d, key in (("inbound", "source"), ("outbound", "dest")):
            for r in sg[d]:
                what = "all traffic" if r["proto"] == "all" else f"tcp/{r['ports']}"
                note = f'   "{r["note"]}"' if r.get("note") else ""
                print(f"    {d:<9} {what:<12} {'from' if d == 'inbound' else 'to  '} {r[key]}{note}")
    print("\n  Security groups are stateful and allow-only: replies are let through, and there is\n"
          "  no deny rule to hide behind. Whatever is not listed here does not pass.\n")


def cmd_roles(e, a):
    print("\n  What each instance is holding. A request to 169.254.169.254 from the instance\n"
          "  returns credentials for its role; no password is asked, because being on the\n"
          "  instance is the password.\n")
    for name, i in e["instances"].items():
        print(f"  {name:<10} metadata: {i['imds']}, hop limit {i['hop_limit']}")
        if i["role"]:
            print(f"  {'':<10} role {i['role']}:")
            for p in e["roles"][i["role"]]:
                print(f"  {'':<10}   {p}")
        else:
            print(f"  {'':<10} no role: nothing to steal here but the instance itself")
        print()
    print("  \"v1 and v2\" means a plain GET is enough, which is what a server-side request\n"
          "  forgery can send. \"v2 only\" wants a PUT with a header first, which most cannot.\n")


def cmd_storage(e, a):
    print()
    for name, b in e["buckets"].items():
        print(f"  {name}   block public access: {'on' if b['block_public_access'] else 'OFF'}")
        for s in b["statements"]:
            cond = f"   if {s['condition']}" if s["condition"] else "   (no condition)"
            note = f'   "{s["note"]}"' if s.get("note") else ""
            print(f"    allow {s['principal']:<12} {s['actions']}{cond}{note}")
        print()
    rts = {rt for ep in e["endpoints"] if ep["service"] == "storage" for rt in ep["route_tables"]}
    rows = [("subnet", "route table", "path to storage")]
    for name, s in e["subnets"].items():
        if s["route_table"] in rts:
            path = "private endpoint: never leaves the provider's network"
        else:
            target, _ = route(e, name, SOMEWHERE)
            path = f"public endpoint, through the {target}" if target else "none"
        rows.append((name, s["route_table"], path))
    table(rows)
    print("\n  A bucket is not in a subnet. No security group stands in front of it. The policy\n"
          "  above is the whole perimeter.\n")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-e", "--estate", metavar="FILE")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("map", help="subnets, instances, on-prem networks")
    sub.add_parser("rules", help="every security group, every rule")
    r = sub.add_parser("reach", help="can a packet get from A to B, layer by layer")
    r.add_argument("--from", dest="src", required=True)
    r.add_argument("--to", dest="dst", required=True)
    r.add_argument("--port", type=int, required=True)
    r.add_argument("--expect", choices=["yes", "no"])
    x = sub.add_parser("exposed", help="what the internet (or on-prem) can reach")
    x.add_argument("--from", dest="src", choices=["internet", "onprem"], default="internet")
    sub.add_parser("roles", help="what each instance is holding")
    sub.add_parser("storage", help="buckets, policies, and the path to them")
    a = p.parse_args()
    if not a.cmd:
        p.print_help()
        sys.exit(0)
    e = load(a.estate)
    {"map": cmd_map, "rules": cmd_rules, "reach": cmd_reach, "exposed": cmd_exposed,
     "roles": cmd_roles, "storage": cmd_storage}[a.cmd](e, a)


if __name__ == "__main__":
    main()

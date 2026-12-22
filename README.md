# Network & Crypto Labs

Exercises for *Infrastructure, Network and Cryptography*, one folder per
session. Laptop open from minute one, two terminals, one log file, and a
growing collection of packets you will be asked to explain.

Sessions are added as they happen. If a folder is missing, the session has not
happened yet. If a folder is present and you have never seen it, you missed a
session.

---

## What this is

Every session has ten-ish exercises. The slides give you the commands; this
repo gives you the commands **plus** what you should see, what to write down,
and the question you are actually being asked, which is rarely "did the
command run".

The point of every exercise is the same and it is worth saying once, here, so
nobody has to say it in the room:

> Every packet carries several claims about who sent it, and none of them is
> authenticated. Your job is to learn which tool reads which claim, and how far
> to trust each one. (Spoiler: not very.)

They are written to be **read** before they are run. Running them takes ten
minutes. Understanding why the output looks the way it does is the part that
transfers to a job.

## Layout

```
templates/session-log.md            how to keep the log, and the flow-table columns
examples/s2_sample.pcap             exercise 10, as it looks when it works. Try the script on this first

session-02-protocols-and-flows/     Ethernet, IP, routing, TCP, UDP, conntrack, DNS, DHCP,
                                    exposure and visibility. Ten exercises.
    README.md                       the exercises, explained
    lab-check.sh                    are the tools there, which interface is which
    flow-table.py                   pcap in, five-tuple table out (you still fill in the thinking)

session-04-network-controls/        Firewalls, IDS/IPS, secure administration, segmentation,
                                    DMZs, NAC, policy design, placement and validation. Ten
                                    exercises, all inside one Kali — no second VM needed.
    README.md                       the exercises, explained
    s4-lab.sh                       builds a four-zone company out of namespaces; installs `on`
    zones.nft                       the firewall policy (one rule left for you to write)
    s4-ids.rules / s4-ips.rules     the same three signatures, watching vs blocking

session-10-wireless-remote-work/    WPA2/WPA3, enterprise Wi-Fi, rogue APs, guest networks, VPN,
                                    posture and VDI. Thirteen exercises and a final challenge.
    README.md                       the exercises, explained
    make-air.py                     builds air.pcap: one minute of Wi-Fi outside an office
    s10-lab.sh                      a café, an office and a WireGuard gateway, out of namespaces
    posture.sh                      the questions a device-posture check asks, of your own Kali

session-11-zero-trust-architecture/ Zero Trust: trust by location versus trust by decision,
                                    PEP / PDP / PA, signals, migrating away from the VPN.
                                    Five exercises and a challenge, on paper and in one file.
    README.md                       the exercises, explained
session-12-cloud-hybrid-security/   Shared responsibility, virtual networks, security groups,
                                    private endpoints, instance roles, hybrid and flow logs.
                                    Ten exercises and a challenge. No cloud account needed.
    README.md                       the exercises, explained
    estate.json                     an invented cloud estate: the network, as a document
    cloud-reach.py                  can A reach B, one layer at a time (prediction first)
    make-flows.py                   builds flows.log: one hour of flow logs from that estate
session-13-resilience-crypto-agility/ Availability and recovery, a crypto inventory and the
                                    deprecation ladder, the quantum threat, and a post-quantum
                                    migration you can put in an order. Five exercises and a challenge.
    README.md                       the exercises, explained
    inventory.csv                   a 60-row cryptographic bill of materials: the estate, as a document
    crypto-scan.py                  grades each row by two clocks; refuses to guess your prediction
    certs/                          five certificates to read by hand; one of them is wrong twice over
    make-certs.sh                   regenerates the certificates, so nothing here is an opaque blob
session-14-integrated-design/       The integrated challenge, part one: a hotel, a bad Saturday, and a
                                    design. Requirements that can fail, a policy, five crypto decisions.
                                    Five exercises and a design review. On paper and in two CSV files.
    README.md                       the exercises, explained
    atalaia.json                    the company: zones, services, flows, threats, constraints
    design-check.py                 finds where your design disagrees with itself
    policy.csv / requirements.csv   starters. You write the rest
session-15-integrated-validation/   The second Saturday. A night shift, one firewall, and an attacker who
                                    never left. Five steps, each unlocked by the one before. Needs
                                    nothing from session 14.
    README.md                       the night, explained
    s15-lab.py                      the hotel, the story and the attacker, all out of namespaces
    policy.csv                      somebody's firewall policy. One line of it is wrong
    requirements.csv                the tests they did not run
    EXTRA.md, make-pki.sh           for home: certificates, post-quantum, sabotage, a signed report
```

Every folder has its own README. Every script answers `--help`.

## How to work

Two terminals, always. One captures, one generates traffic. Start the capture
**before** you generate, stop it **after**. Traffic you did not capture is
traffic that, for assessment purposes, did not happen.

One log file, always:

```bash
mkdir -p ~/labs && cd ~/labs
script -a ~/labs/session.log      # records everything you type and everything you see
date -Is                          # first line of every exercise
```

For each exercise the log gets three things: the command, the output, and one
line saying what you expected. That third line is the one that gets marked.
Anyone can paste output. Not everyone can say, in advance, what it should be.

The log is your project appendix. Details in [`templates/session-log.md`](templates/session-log.md).

## Scope

Non-negotiable, and it is also the first thing in every session README.

- **Your two lab VMs, the host-only segment between them, and the public
  endpoints named on the slide.** Nothing else.
- Not the gateway. Not your host machine. Not your neighbour's VM, however
  tempting the port they left open. Not the campus network.
- If a command has `nmap` in it and the target is not your own VM, stop and
  re-read this section.

The lab segment is host-only for a reason. Everything on it is yours to break.
Everything off it is somebody else's, and they did not sign up for a course.

## Some opinions, baked in

A few things here will refuse to do what you ask, briefly and with a reason:

| Thing | What it refuses |
|---|---|
| `flow-table.py` | Filling in the *expected* column for you. It can count packets. It cannot know what you thought would happen, and that column is the whole exercise. |
| `flow-table.py` | Calling a UDP flow with no reply "closed". No reply on UDP means no reply. It does not mean anything else, and the script will not pretend otherwise. |
| `flow-table.py` | Hiding silent flows. A single SYN with no answer is one packet and a finding; it is listed by default, and `--min-packets` is how you opt out. |
| `cloud-reach.py` | Answering a reachability question before you have committed to a prediction, calling a subnet private because of its name, and calling anything "secure". |
| `crypto-scan.py` | Answering `plan` before you have committed to a prediction, ranking by key size alone (256 < 2048 does not make a curve weaker than a 2048-bit RSA key), and calling anything "secure" or "quantum-safe". |
| `design-check.py` | Accepting `any` in a policy, and calling a design good. No findings means it agrees with itself; so does a very consistent mistake. |
| `s15-lab.py` | Measuring a blast radius before you guess one, and closing the door before you have written the test that would have found it. |
| `lab-check.sh` | Guessing which interface is your lab segment. It shows you the addresses and lets you decide, because "the traffic leaves through eth0" is an assumption until `ip route get` says so. |

## Two conventions

**Every finding names its capture point.** Interface, filter, and clock. A
finding with no capture point cannot be checked, and a finding that cannot be
checked is an opinion with a timestamp.

**Silence is not a result.** Three stars in a traceroute, no reply on a UDP
probe, an nmap port marked `filtered`: in all three cases you know that
something did not answer. You do not know what, or where, or why. Write the
honest version.

## Contributing

Found a command that does not do what the README says, on a distribution the
README did not anticipate? Open an issue with the distribution, the command and
the output. Corrections welcome; opinions clearly labelled as such, please.

## Licence

MIT. See `LICENSE`.

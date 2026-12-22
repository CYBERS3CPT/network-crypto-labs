# Session 15 — The second Saturday

A week ago somebody broke into Atalaia Hotels and 212 guests could not get into
their rooms. Tonight you are on the night shift, from 20:30 to 22:30. Five
steps, one story, and each answer unlocks the next message.

**You need nothing from session 14.** Everything is in this folder.

---

## Before the class (10 minutes, the day before)

```bash
cd network-crypto-labs && git pull
sudo apt install -y iproute2 nftables tcpdump openssl
mkdir -p ~/second-saturday
cp session-15-integrated-validation/* ~/second-saturday/
cd ~/second-saturday
sudo ./s15-lab.py up && sudo ./s15-lab.py down
```

If the last line says `Hotel demolished`, you are ready. If it says anything
else, send the text to the teacher **before** the class, not at 20:35.

---

## How it works

```bash
cd ~/second-saturday
sudo ./s15-lab.py shift         # start, or read the current message again
sudo ./s15-lab.py answer ...    # each message says what it wants to hear
sudo ./s15-lab.py hint          # three per step, one point each
sudo ./s15-lab.py skip          # shows the answer and moves on, no points
```

- It is individual. Five points a step, and wrong answers are free.
- We are online. When you finish a step, write `1 ok`, `2 ok` in the chat, and no
  spoilers. If you are stuck, paste the command and its output, as text.
- Late, or rebooted? `sudo ./s15-lab.py shift --from 4` puts you at step 4.

| Time | Step | You will |
|---|---|---|
| 20:30 | 1. Handover | see the old network fail |
| 20:45 | 2. The new policy | fix one line of a firewall |
| 21:05 | 3. Somebody is knocking | find the machine that should not be talking |
| 21:25 | Break | |
| 21:35 | 4. Room 214 | catch a log that lies |
| 22:00 | 5. A new door | find it, test it, shut it |
| 22:20 | The director | three sentences |

**The hotel.** Nine zones, and a firewall in the middle. All of it lives inside
your Kali. Nothing leaves your machine, and nothing should.

| Zone | Address | What it is |
|---|---|---|
| `internet` | 203.0.113.66 | everybody else |
| `guest` | 10.40.10.10 | guest Wi-Fi |
| `desk` | 10.40.20.20 | reception |
| `pms` | 10.40.30.30 | bookings, invoices, guest records |
| `pay` | 10.40.40.40 | card terminals |
| `locks` | 10.40.50.50 | the machine that controls the door locks |
| `backup` | 10.40.60.60 | backups |
| `jump` | 10.40.70.70 | `jump01`, where the administrators work from |
| `cloud` | 172.20.10.10 | the booking site |

---

## Step 1 — 20:30, Handover

```bash
sudo ./s15-lab.py shift
sudo ./s15-lab.py night
sudo ./s15-lab.py blast --zone guest --expect 3
```

`night` replays last Saturday's attack. `blast` tries every service in the hotel
from a guest's laptop; the 3 is only a guess, so put your own.

**Answer:** `sudo ./s15-lab.py answer <doors> <services>`

**Why bother, when we know it is broken?** A test that has never failed has never
been tested.

---

## Step 2 — 20:45, The new policy

`policy.csv` is the list of what is allowed, one line each. Everything else is
dropped. `requirements.csv` is the list of tests. One line of the policy is wrong.

```bash
sudo ./s15-lab.py load policy.csv
sudo ./s15-lab.py test requirements.csv
```

| Verdict | Means |
|---|---|
| `ok` | behaves as it should |
| `BLOCKED` | it should work, and a rule is missing |
| `NOT BLOCKED` | it should be closed, and a rule is letting it through |

Fix the line, then load and test again:

```bash
nano policy.csv          # Ctrl+O and Enter to save, Ctrl+X to leave
```

**Answer:** `sudo ./s15-lab.py answer done`

---

## Step 3 — 21:05, Somebody is knocking

First, who is being refused? Run it twice, half a minute apart.

```bash
sudo ./s15-lab.py drops
```

Then watch every new connection that reaches the firewall. Ctrl+C to stop.

```bash
on fw tcpdump -nnq -i any 'tcp[tcpflags] == tcp-syn'
```

How to read one line:

```
fw-desk  In   IP 10.40.20.20.51234 > 10.40.30.30.443: tcp 0
fw-pms   Out  IP 10.40.20.20.51234 > 10.40.30.30.443: tcp 0
```

Reception (`10.40.20.20`) wants the booking system (`10.40.30.30`), port `443`.
It went **In** and came **Out**: the firewall let it through. A packet that goes
**In** and never comes **Out** died in the firewall.

**Answer:** `sudo ./s15-lab.py answer <machine> <port>`, with the zone's name.

**Think about it.** The firewall worked. The attacker is still inside. Which of
those two sentences does the director need to hear?

---

## Step 4 — 21:35, Room 214

There are two copies of the door log. The controller's, which you no longer
trust, and `jump01`'s, which was signed as it was collected.

**1. Does the controller's copy match the signatures?**

```bash
sudo ./s15-lab.py verify
```

**2. What was changed?** Use the number of the block that failed.

```bash
diff evidence/controller/block-NN.csv evidence/archive/block-NN.csv
```

`<` is the controller's version. `>` is what `jump01` signed.

**3. Is that all?** There should be twenty blocks, 01 to 20.

```bash
ls evidence/archive/*.csv
```

**Answer:** `sudo ./s15-lab.py answer <changed block> <real card> <missing block>`

**Think about it.** Every signature that is left is valid, and there is still a
hole in the log. A signature proves that a block was not changed. It does not
prove that you have all of them.

---

## Step 5 — 22:00, A new door

Somebody changed the firewall. All your tests still pass.

**1. Find it.** `locks` should open nothing.

```bash
sudo ./s15-lab.py test requirements.csv
sudo ./s15-lab.py blast --zone locks --expect 0
```

**2. Write the missing test, and watch it fail.** Put the zone and the port that
`blast` showed you in place of ZONE and PORT.

```bash
echo 'R90,locks,ZONE,PORT,deny,the door that opened tonight' >> requirements.csv
sudo ./s15-lab.py test requirements.csv
```

**3. Shut the door, and watch it pass.**

```bash
sudo ./s15-lab.py load policy.csv
sudo ./s15-lab.py test requirements.csv
```

**Answer:** `sudo ./s15-lab.py answer done`

**Think about it.** When something stops working, somebody phones. When something
opens that should not, nobody does.

---

## 22:20 — The director is on the phone

Three sentences, in the chat, for somebody who runs hotels and not networks:

1. What we found.
2. What we fixed, and how we know.
3. What is still wrong, and what you need to decide.

They will ask: **"So are we secure now?"** You may not say yes. You may not say no.

---

## Clean up

```bash
sudo ./s15-lab.py down
```

**At home, if you want more:** `EXTRA.md`. Certificates, post-quantum in bytes, a
sabotage game, signing your own report, and running your own design from
session 14.

**The model, honestly.** One host per zone, and the services are banners. "Last
week's network" is modelled as a firewall that allows nearly everything. The
attacker is a Python loop.

---

## The unit, in five lines

Fifteen sessions, and most of it comes down to this.

1. Every packet makes claims. Know which ones were authenticated.
2. Draw who opens the connection. Most bad designs are a wrong arrow.
3. Plan for the night the first control fails.
4. Every key has a holder, an expiry, and a bad day.
5. Say what you tested, what you did not, and what is still your opinion.

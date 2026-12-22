# Session 14 — The integrated challenge, part one: design it

One company, one bad Saturday, and a design you will have to defend. Five
exercises and a design review, about two and a half hours. Tonight is on
paper and in two CSV files. In session 15 there is a real firewall, and the
attacker comes back.

Nothing tonight is new. Every idea in it is from sessions 1 to 13. What is new
is that nobody tells you which session.

The whole session in one sentence: **a design is a list of decisions, each with
a threat it answers, a price it costs, and a test that could prove it wrong.**

---

## Before you start

**Scope.** Atalaia Hotels is invented. The scripts read files and touch no
network. Do not go looking for a real hotel with the same problems. You would
find one, and that is not the exercise.

**This is not your project.** Same method, different company. The method
transfers; the answers do not.

**Your working folder.** Session 15 has its own files and needs nothing from here.

```bash
mkdir -p ~/atalaia && cp atalaia.json design-check.py policy.csv requirements.csv ~/atalaia/
cd ~/atalaia
script -a ~/atalaia/session14.log
date -Is
./design-check.py --help
```

**Files you will produce.**

| File | What it is |
|---|---|
| `~/atalaia/session14.log` | the log |
| `~/atalaia/policy.csv` | every allowed path, one per row. Everything else is denied |
| `~/atalaia/requirements.csv` | what must be true, written so that it can be tested |
| `~/atalaia/decisions.md` | the crypto decisions, and the three design choices you will defend |

**What is in the folder.**

| File | What it is |
|---|---|
| `atalaia.json` | the company: zones, services, flows, threats, constraints |
| `design-check.py` | finds where your design disagrees with itself; will not tell you it is good |
| `policy.csv`, `requirements.csv` | starters, with one or two rows each |

---

## The company

Atalaia Hotels: three hotels, 210 staff, two people in IT. One hotel is
modelled here. The booking site lives in a cloud virtual network. Everything
else is in the hotel, on one flat network.

```bash
./design-check.py brief
```

**Saturday, 23:00.** Somebody logged in to the door-lock controller from the
internet, by remote desktop, with the lock vendor's support password. The same
password works at every hotel that vendor supports. From the controller they
opened the PMS database, looked at the backup share, and then, for reasons
nobody has established, cancelled every key card in the building.

212 guests came back from dinner and could not get into their rooms. That is
the only reason anybody noticed.

Afterwards, three questions had no answer: what was copied, whether the door
log had been edited, and whether whoever it was had left.

---

## Part 1 — Read the company before you fix it

### Exercise 1 — Draw the boundaries that are not there

**Time:** about 20 minutes. Paper, then one command.

1. Draw the nine zones and the ten flows (B01 to B10). One line per flow, with
   an arrow for **who opens the connection**. Not for which way the data goes.
2. Mark every line that crosses from something you trust less into something
   you trust more. Those are trust boundaries. Today none of them has a guard.
3. Predict, in the log: if one guest's laptop is infected tonight, how many
   internal services can it open? Then ask.

```bash
./design-check.py blast --zone guest --expect <your number> --as-is
./design-check.py asis
```

**Question for the log.** `asis` prints nine lines and seven are nearly
identical. What does that tell you about the value of attacking any
*particular* machine in this hotel?

**What good looks like.** Arrows that show direction. B03 and B07 can each be
drawn two ways round, and which way you choose will matter a great deal in
exercise 4.

---

### Exercise 2 — Saturday, one step at a time

**Time:** about 15 minutes.

Write the attack as a chain. For each step: from where, to where, which port,
and which **fact in the brief** made it possible.

| Step | From → to | What made it possible | Evidence or inference? |
|---|---|---|---|
| 1 | internet → locks:3389 | remote desktop exposed; shared vendor password | evidence |
| 2 | | | |
| 3 | | | |
| 4 | | | |

Then two more:

1. Circle the **cheapest** step to break. Then circle a second one, for the
   night the first control fails.
2. For T2 to T6, write one line each: the first step, and the asset at the end.

**What good looks like.** The last column is honest. The brief says the
database was *opened*. It does not say anything was copied. "They stole the
guest records" is an inference, and a report that prints it as a fact will be
asked for the packet.

---

## Part 2 — Requirements, then rules

### Exercise 3 — Requirements that can fail

**Time:** about 20 minutes. Fill in `requirements.csv`.

A requirement nobody can fail is a wish. "The network shall be segmented" is a
wish. This is a requirement:

```
id,threat,from,to,port,expect,why
R01,T2,guest,pms,443,deny,a guest has no business with other guests' invoices
```

- `threat` is T1 to T6, or `-` for a path that simply has to work.
- `expect` is `allow`, `deny`, or `paper`.
- `paper` is for what no packet can test. T5 and T6 will need it. Leave
  `from`, `to` and `port` empty, and make `why` a sentence somebody could still
  prove wrong.
- A comma inside `why` needs double quotes around the sentence. CSV has been
  ruining evenings since before you were born.

**Write at least:** six `deny`, one requirement for every threat, and one
`allow` for every path in your policy (you will come back for those after
exercise 4).

**Question for the log.** T4 is the internet link failing. Which requirement
answers it, and is it an `allow` or a `deny`? K2 is the hint.

---

### Exercise 4 — The policy

**Time:** about 25 minutes. Fill in `policy.csv`.

One row per allowed path. Default deny is already there; you do not write it.

```
id,from,to,port,flow,why
P01,desk,pms,443,B01,reception works in the PMS all day
```

**Three decisions are hiding in here.** For each one, the options, your choice,
and *what you gave up* go in `decisions.md`.

| Decision | One way | The other way |
|---|---|---|
| **B03** Reservations | the cloud pushes to the PMS | the PMS goes and fetches |
| **B07** Backup | the PMS writes to the backup | the backup reaches in and takes |
| **B09** Vendor | straight to the controller, more carefully this time | through the jump host |

Then let the script look for contradictions:

```bash
./design-check.py check
./design-check.py blast --zone guest --expect 0
./design-check.py blast --zone cloud --expect <your number>
./design-check.py blast --zone jump  --expect <your number>
```

`check` reports six kinds of finding:

| Finding | Means |
|---|---|
| `FLOW` | the business is broken. All the options that would fix it are listed; not all of them are wise |
| `RULE` | a rule with no reason, or with the wrong one |
| `EDGE` | something the internet can open. It does not go away if you need it. Answer it in writing |
| `CLASH` | a requirement and a rule say opposite things |
| `REQ` | a threat nobody answered, or a requirement nobody can test |
| `TEST` | an allowed path that no requirement checks |

**Question for the log.** Your jump host probably has the largest blast radius
in the design. That is not a mistake. What has to be true about `jump` for it to
be acceptable?

**What good looks like.** Around fourteen rules. If you have thirty, some of
them are for flows that do not exist. If you have eight, the hotel is closed.

---

## Part 3 — Cryptography is five decisions, not one adjective

### Exercise 5 — Five decisions

**Time:** about 25 minutes. In `decisions.md`.

"It is encrypted" is not a decision. For each row: the mechanism, who holds the
key, and what happens on the day the key is lost or leaks.

| # | Where | What you must decide |
|---|---|---|
| D1 | Reception → PMS (B01) | TLS versions; who issues the certificate; how the staff stop clicking through warnings |
| D2 | PMS → lock controller (B02) | K1 says TLS 1.2 for another year. How do you live with the exception, and when does it end? |
| D3 | The door log (T5) | Hash, MAC or signature? The controller itself may be the attacker |
| D4 | The backup (B07) | Where the key is, given that the PMS may be the machine that was lost |
| D5 | Hotel ↔ cloud (B03) and T6 | K5 says 12 years. Which key exchange, and which data goes first? |

**The one people get wrong is D3.** A hash stored next to the log proves that
whoever edited the log can also run `sha256sum`. A MAC proves that somebody
with the shared key wrote it, and if the controller has the key, so does
whoever owns the controller. A signature lets anybody check without being able
to forge. But it still has to be made *somewhere*, and before the attacker
arrives. Decide where, and how often.

**What good looks like.** Every row ends with a name, a place, and a bad day.
"The key is in the safe in the manager's office, and the second copy is with the
accountant" beats "keys are managed securely", which is not a place.

---

## Design review — argue with a neighbour

**Time:** about 20 minutes. Pairs, ten minutes each way.

Swap files. The reviewer may ask only three kinds of question:

1. **"What happens if this one fails?"** Point at any control.
2. **"Which threat is this for?"** Point at any rule.
3. **"What did that cost you?"** Point at any decision.

The designer answers out loud, without editing the file. Every question without
an answer goes in the log. Those are the first things to fix.

**Scorecard.** One point each.

| # | Item |
|---|---|
| 01 | The arrows show who opens the connection |
| 02 | The attack chain separates evidence from inference |
| 03 | Two controls break the chain, not one |
| 04 | Every threat T1 to T6 has a requirement that could fail |
| 05 | `check` is clean, except for findings answered in writing |
| 06 | B03, B07 and B09 each have a choice and a price |
| 07 | D3 survives an attacker who owns the controller |
| 08 | Every key has a holder and a bad day |
| 09 | K1 to K6 are respected, not wished away |
| 10 | "Secure" appears nowhere a specific claim belongs |

---

## When you finish

- `./design-check.py check` with nothing left except what you decided to keep.
- `policy.csv` and `requirements.csv` in `~/atalaia`. Keep them: at home, after
  session 15, you can load them into a real firewall.
- One sentence in the log: **which of your requirements is most likely to
  fail when it meets a real firewall?** Write it down before you find out.

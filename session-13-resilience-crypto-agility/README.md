# Session 13 — Resilience, crypto agility and emerging developments

Availability and recovery, a crypto inventory and the deprecation ladder, the
quantum threat, and a post-quantum migration you can put in an order and
defend. Five exercises and a final challenge, about two and a half hours.

No quantum computer required, and no cloud account. Tonight's estate is a CSV
file and a handful of certificates, which is closer to the truth than it
sounds: you cannot migrate cryptography you never wrote down, and most of this
job is reading what you already have and dating it.

The whole session in one sentence: **you cannot migrate what you cannot name;
the winning algorithm is tonight's answer, and the inventory is the
deliverable.**

---

## Before you start

**Scope.** The inventory is invented and lives in `inventory.csv`. The
certificates in `certs/` are self-signed throwaways naming hosts in
`example.internal` and `example.com`, with no private keys kept — they exist to
be read, not trusted. Nothing in this session touches a real host, a real CA or
a real key. Do not point `openssl s_client` at anything that is not yours, and
do not go looking for the "real" versions of these names.

**Tools.** `openssl`, `awk`, `sort`, Python 3, a text editor. All already on
your Kali.

```bash
./crypto-scan.py --help
openssl version
```

**One log**, as in [`templates/session-log.md`](../templates/session-log.md).
For each exercise: the time, the command and its output, and one line written
*before* you run anything saying what you expect. One of tonight's scripts
enforces that last part, same as session 12, so you may as well get used to it.

**Files you will produce.**

| File | What it is |
|---|---|
| `~/s13/session13.log` | the log |
| `~/s13/crypto.md` | the inventory, the verdicts, the migration order (challenge) |

```bash
mkdir -p ~/s13 && cp -r inventory.csv crypto-scan.py certs ~/s13/
cd ~/s13
script -a ~/s13/session13.log
date -Is
```

**What is in the folder.**

| File | What it is |
|---|---|
| `inventory.csv` | 60 rows: a cryptographic bill of materials for an invented company |
| `certs/*.pem` | five certificates to read by hand; one of them is wrong |
| `crypto-scan.py` | reads the inventory; grades each row by two clocks, refuses to guess your prediction |
| `make-certs.sh` | regenerates the certificates, so no file here is a blob you cannot reproduce |

The inventory columns, left to right:

```
host  component  algorithm  bits  sig  protocol  expiry  secrecy
 $1      $2         $3       $4    $5     $6        $7       $8
```

`secrecy` is the one people forget: how many years someone decided this data
has to stay confidential. It does nothing to how strong the algorithm is today,
and everything to how urgently it must change.

---

## Part 1 — Availability and recovery

### Exercise 1 — Put a number on it

**Time:** about 15 minutes. Paper.

Confidentiality and integrity get the attention. Availability gets the invoice,
and encryption quietly turns a confidentiality control into an availability
problem: lose the key and the data is gone exactly the way shredding it is gone.

**The scenario.** A customer portal. Its database is backed up every night at
02:00. The backup is encrypted; the key lives in the provider's key management
service, which the provider manages. The last time anyone restored from one of
these backups, start to finish, was never.

**What to do.**

1. Set an **RPO** and an **RTO** you would be willing to sign your name under,
   and say what each one costs to reach: how often the backup must run, and how
   fast you must be able to restore.
2. The backup is encrypted. Write down where the key is, who can destroy it,
   and what your RTO becomes if the thing you lost tonight is *the key*, not the
   data.
3. One sentence for the log: redundancy, backup and archive survive different
   disasters. Which of the three protects you against someone running the wrong
   `DELETE` at 02:01, one minute after the backup?

**Deliverable.** The two numbers with their costs, the key-loss answer, and the
one sentence.

**What good looks like.** "The provider does backups" is not the same sentence
as "we have restored *our* data to the point we need, and timed it." A number
nobody agreed to in advance is not a target; it is a surprise waiting for the
worst possible day.

---

## Part 2 — Crypto inventory and deprecation

### Exercise 2 — Read one certificate

**Time:** about 10 minutes.

Session 5 taught the algorithms. This is the question of where they are, one
certificate at a time, by hand, before a script does it for sixty.

```bash
cd ~/s13/certs
openssl x509 -in portal.pem -noout -subject -enddate
openssl x509 -in portal.pem -noout -text | grep -E 'Signature Algorithm|Public-Key'
```

**What to do.**

1. For `portal.pem`, fill one inventory row by hand: the public-key algorithm
   and its size, the signature algorithm, and the expiry date.
2. Run the same two commands against each of the other four certificates. One
   of them is wrong twice over. Name it, and quote the exact line — the
   signature algorithm *and* the key size — that condemns it.
3. One of the five is not broken at all, only expired. Which, and which single
   line tells you?

**Deliverable.** The row for `portal.pem`, the condemned certificate with its
two quoted lines, and the expired one.

**Question for the log.** `openssl x509 -text` prints "Public-Key: (2048 bit)"
for RSA and "(256 bit ... 128 bit security level)" for the P-256 curve. Why is
the 256-bit curve not the weaker of the two? Hold that answer; exercise 3 is
built on it.

**What good looks like.** "It looks modern" is not a finding. "sha1WithRSA­
Encryption, line 4" is. A finding has a line number.

---

### Exercise 3 — Query the whole estate

**Time:** about 20 minutes.

Now sixty rows at once, with the same `awk` you used on the flow log in session
12. The file is a cryptographic bill of materials — a **CBOM** — and the whole
skill is asking it the right questions.

```bash
cd ~/s13

# every SHA-1 signature still in service
awk -F, '$5 ~ /sha1/ {print $1, $2}' inventory.csv

# every RSA or DH key under 2048 bits
awk -F, '$3 ~ /RSA|DH/ && $4 < 2048 {print $1, $2, $4}' inventory.csv

# anything still on TLS 1.0 or 1.1
awk -F, '$6 ~ /TLS1\.[01]/ {print}' inventory.csv
```

**A trap, on purpose.** The obvious query for "weak keys" is `$4 < 2048`. Run
it, and it hands you every ECDSA, Ed25519 and AES row in the file, because 256
is less than 2048. Bits are not comparable across families: a 256-bit curve and
a 128-bit AES key are strong; a 1024-bit RSA key is not. The query that filters
by `$3` first is the one that finds the *two* keys worth a finding. A tool — or
an auditor — that forgot this sends you to fix the wrong row.

Then let the script count, and check its arithmetic against your own:

```bash
./crypto-scan.py ladder          # how many on each rung
./crypto-scan.py status          # every row, with a verdict and a reason
```

**What to do.**

1. Count the rows on each rung: retire now, deprecate, keep. Agree with the
   script or argue with it, in the log.
2. One host appears three times, on three different rungs. Find it. Why is that
   the dangerous kind — worse than a host that is simply all bad?
3. Sort the "retire now" rows by the `secrecy` column. Which of them, if it
   leaked, would still hurt in ten years?
4. Write the one-line finding for the single worst row: the host, the
   component, and the column that condemns it.

**Deliverable.** The three counts, the three-rung host, the sorted retire list,
and the one-line finding.

**What good looks like.** The front door of a host can be a modern TLS 1.3 while
a certificate behind it is signed with SHA-1 and its backup holds a 1024-bit
key. Ranking by what is *easiest to fix* and ranking by what it *protects* give
two different lists. The second one is the one that matters.

---

## Part 3 — The quantum threat

### Exercise 4 — Who gets saved first

**Time:** about 15 minutes.

A quantum computer that does not exist yet still threatens traffic you send
tonight, because the recording starts now. Shor's algorithm undoes public-key
key exchange and signatures; Grover's only halves a symmetric key. So the
urgent list is not "what is broken" — it is "what is long-lived *and*
recordable".

```bash
./crypto-scan.py harvest
```

**What to do.**

1. Forget "broken" for a minute. From the rows that are **not** retire-now,
   which are harvest-now targets: long secrecy, over a key exchange Shor would
   undo? The script ranks them; you explain the ranking.
2. The row at the top is perfectly healthy by exercise 3's ladder — a strong,
   current key. Explain, in two sentences, why strong-and-current still puts it
   first here.
3. Mosca's inequality: if **X** (years the data must stay secret) plus **Y**
   (years to migrate) is greater than **Z** (years until a quantum computer),
   you are already late. You cannot change Z. Pick the top row and say which of
   X and Y you actually control, and which one you chose years ago.

**Deliverable.** The ranked harvest list in your own words, the two-sentence
answer for the top row, and the X/Y/Z reasoning.

**Question for the log.** Two lists now exist: "broken today" and "recordable
today". Name one row that is on the second and not the first. That row is the
whole point of the session.

---

## Part 4 — Post-quantum migration

### Exercise 5 — Order the migration

**Time:** about 20 minutes.

The standards are published: **ML-KEM** (FIPS 203) for key exchange, **ML-DSA**
(FIPS 204) and **SLH-DSA** (FIPS 205) for signatures, finalised in August 2024.
The hard part is not the names. It is the order you move sixty things in, and
being able to defend it.

`plan` sorts one row into **retire-now**, **pq-first** or **schedule**. It will
not answer until you pass `--expect`. Write the prediction in the log first.

```bash
./crypto-scan.py plan --item payments:backup   --expect retire-now
./crypto-scan.py plan --item hr-archive:at-rest --expect pq-first
./crypto-scan.py plan --item release-signing:code-sign --expect schedule
```

**What to do.**

1. Predict and then check the three rows above, and three more of your own
   choosing — at least one from each bucket.
2. Write the migration as four ordered groups, each with one sentence of
   reasoning:
   - **Retire now** — broken by today's computers. No quantum argument needed.
   - **PQ first** — healthy today, but long-lived and recordable. Harvest-now
     targets.
   - **Public TLS to hybrid** — a classical plus a post-quantum key exchange
     together (for example X25519 with ML-KEM-768), so a break in either half
     still leaves the session covered. Cheap, already shipping in browsers, and
     it defeats recording at the front door.
   - **Schedule** — signatures and short-lived sessions, which only have to hold
     until Z. Move once the standards settle in your stack.
3. One row's bucket will feel wrong to you. Argue with the script in the log,
   and either change your mind or write down why it is wrong.

**Deliverable.** Six predictions with results, the four ordered groups, and the
one argument.

**What good looks like.** Crypto-agility is the actual deliverable. Tonight's
answer is ML-KEM; next decade's will be something else, and a system where the
algorithm is negotiated, named and in the inventory accepts that change as a
config edit. One where it is hard-coded and undocumented never really finishes
migrating. You know you are done with the old algorithm when the query for it
returns zero rows.

---

## Final challenge — the crypto-resilience brief

**Time:** about 25 minutes.

Write the brief a director could act on, from tonight's files only — the
inventory, the certificates, and the recovery scenario from exercise 1 — for a
reader who has not seen them.

**What to deliver** in `~/s13/crypto.md`:

1. **Inventory.** The CBOM, and one paragraph on how you built it: which
   commands, and the one query you nearly got wrong (exercise 3's trap).
2. **Deprecation.** The five worst rows today, ranked, each with the evidence
   (the column that condemns it) and the fix.
3. **Quantum.** The harvest-now targets, ranked by secrecy times exposure, with
   the one that is strong-but-first called out and explained.
4. **Order.** The four groups from exercise 5: retire now, PQ first, public TLS
   to hybrid, schedule. One sentence of reasoning each.
5. **Agility and recovery.** One change that makes the *next* algorithm swap a
   config edit, and the answer to exercise 1's key-loss question — because a
   migration plan that forgets the key is still protecting data it can no longer
   read.

**Scorecard.** One point each:

| # | Item |
|---|---|
| 01 | RPO and RTO set, with the key-loss case answered honestly |
| 02 | One certificate read by hand, the wrong one named by its two lines |
| 03 | The `$4 < 2048` trap named, and the right query given |
| 04 | The three-rung host found, and why it is the dangerous kind |
| 05 | Harvest-now separated from broken-today, with a row on the second list only |
| 06 | The strong-but-first row explained with Mosca's X, Y, Z |
| 07 | Migration in four defensible groups, not alphabetical |
| 08 | One agility change that makes the next swap cheap |
| 09 | "Secure" used nowhere a specific claim belongs instead |
| 10 | Every finding names a host, a component and a column |

---

## Clean up

Nothing was installed and nothing was changed outside `~/s13`.

```bash
exit                                   # closes the script log
ls -l ~/s13/
```

Keep `crypto.md` and the log. They are project appendix material, and the
integrated challenge at the end of the unit will assume you still have them.

---

## Reading

- NIST **FIPS 203 / 204 / 205** — ML-KEM, ML-DSA, SLH-DSA. The standards
  themselves, finalised August 2024. Short introductions, then the hard part.
- NIST **IR 8547** (draft), *Transition to Post-Quantum Cryptography
  Standards*. What gets deprecated, and the dates attached.
- NIST **SP 1800-38**, *Migration to Post-Quantum Cryptography*. The practice
  guide, including how to build the inventory you built tonight.
- Your national cyber agency's PQC guidance (NCSC, CISA, ANSSI, and others).
  Short, managerial, vendor-neutral — the version to hand to a director.

Check the current version of each before you cite it. The dates in this field
move, and a standard you cite by last year's name is a finding against you.

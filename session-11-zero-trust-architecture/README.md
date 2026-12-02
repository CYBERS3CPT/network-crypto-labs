# Session 11 — Zero Trust architecture

Verify explicitly, grant least privilege, assume breach. Five exercises and a
final challenge, about two and a half hours, on paper and in one text file.
No lab tonight: the only tools are a pen, a text editor and last week's
`remote.md`.

The whole session in one sentence: **a VPN answers "is this laptop on our
network?", Zero Trust answers "should this person, on this device, in this
state, do this action, right now?", and it has to answer that again on every
request.**

---

## Before you start

**Scope.** Everything tonight is a design exercise on paper or in a Markdown
file. Do not scan, probe or log in to any system to do these exercises. The
company, the people and the applications are invented; any resemblance to a
real organisation is a coincidence.

**One log.** Keep the usual log, as in [`templates/session-log.md`](../templates/session-log.md).
For each exercise write three things: the time (`date -Is`), your answer, and
one line, written *before* you look at the model answer in class, saying what
you expected to find. Zero Trust is full of decisions that look obvious until
you write them down.

**Files you will produce.**

| File | What it is |
|---|---|
| `~/s11/session11.log` | the log, as above |
| `~/s11/ana-finance.md` | the rule and the migration step from the challenge |
| `~/remote.md` | the remote-work table from session 10, updated with the new column |

```bash
mkdir -p ~/s11 && cd ~/s11
script -a ~/s11/session11.log
date -Is
```

---

## Part 1 — Locating trust

### Exercise 1 — Where is the implicit trust?

**Time:** about 20 minutes.

**The scenario.** Ana is a finance analyst. On Monday morning she works from
home. She turns on her company laptop, connects the VPN, and opens the HR
portal in the browser. The HR portal shows her a link to a shared folder
containing salary files. She opens one. Later she sends a print job to the
third-floor printer, which is on the office subnet.

**What to do.**

1. Write the request path as a numbered list, from "Ana presses connect" to
   "the printer prints the page". Use one line per hop. Hops include the VPN,
   the portal, the file share and the printer.
2. For each hop, write two things in a table:
   - **What is checked.** Be literal. "The password was correct" is a check.
     "The laptop is in the VPN group" is a check. "She is trusted" is not a
     check, it is a conclusion.
   - **What is assumed.** Something the system accepts without checking it at
     that moment: an address range, a session that was valid an hour ago, a
     device that was healthy when it connected.
3. Circle the assumption that, if it were removed, would stop the printer job
   and the salary file, but would not stop the HR portal. Explain why in two
   sentences.

**Deliverable.** A table with at least five rows, one per implicit trust
decision, and the answer to step 3.

**Question for the log.** Name one place where the network location is the
only thing that decides. Is there a second place where the location is
*not* the decision but still gets treated as one?

**What good looks like.** Every row answers "against what should this be
checked?" If your last column says "trusted" or "fine", go back to step 2.

---

## Part 2 — Principles and the policy decision

### Exercise 2 — Map the parts

**Time:** about 20 minutes.

**The request.** Ana, on her managed laptop, on café Wi-Fi, opens
`https://hr.company.example`. She has signed in at the identity provider in
the past hour, with a phishing-resistant second factor.

NIST SP 800-207 describes three logical components. Use its names, not
yours:

- **Policy Enforcement Point (PEP)** — the gate. It lets the request through
  or does not. Examples: a reverse proxy, a ZTNA broker, an API gateway.
- **Policy Decision Point (PDP)** — the policy engine. It answers "allow",
  "limited" or "deny", using the signals it is given.
- **Policy Administrator (PA)** — sets up the trust path and issues the session
  token or certificate the PEP accepts.

**What to do.**

1. Draw the flow, in ASCII or on paper, with the request arriving at the PEP,
   the PEP asking the PDP, and the PDP's answer coming back.
2. Label each box with a concrete product or service in *your* company. If
   you do not know which product it is, write the question you would need to
   ask IT, and label the box with that question.
3. List two signals the PDP needs before it can answer. For each signal,
   name the system that owns it: the identity provider, the MDM, the EDR, the
   SIEM, the application itself.
4. Write one sentence: what does the PDP do when the MDM cannot be reached?

**Deliverable.** The diagram, the labelled boxes, the two signals with owners,
and the sentence in step 4.

**Question for the log.** Which of your signals comes from the device, and is
that signal's source inside your organisation? If not, why would you trust it?

**What good looks like.** The PDP does not talk to the user. It talks to
systems. A diagram where the user's laptop asks the application for
permission directly has no policy engine in it.

---

### Exercise 3 — Write one rule

**Time:** about 20 minutes.

**The rule.** Write an access rule for the HR portal. It must say:

| Field | What to write |
|---|---|
| **Who** | Which group, from which directory. |
| **Device** | Which state: managed, encrypted disk, host firewall, EDR running, patch level. |
| **Identity strength** | Which authentication, and how recent. |
| **Actions** | Read, export, download, edit, print. Name each one you allow. |
| **Duration** | How long the session lasts before it is checked again. |
| **Limited** | What the user may still do if only the device check fails. |
| **Deny** | What happens if the identity check fails. |
| **If the policy engine is down** | Fail open or fail closed, and why. |

**The test.** Every condition must be something a system can answer yes or no
to. "The user is careful", "the user is trustworthy" and "the laptop is
secure" all fail the test. Replace each one with a check a system could make.

**Deliverable.** The rule, in a Markdown file, with every field filled.

**Question for the log.** Which condition did you have to rewrite to make it
checkable? What did the rewritten version look like?

**Model shape.** A correct rule is short. It is not a document. If yours runs
to three pages, you are writing the policy for the whole company, not the rule
for one application.

---

### Exercise 4 — Classify four applications

**Time:** about 20 minutes.

**The estate.** Four applications are used today through the VPN:

| Application | Protocol | Notes |
|---|---|---|
| HR portal | HTTPS, web | Used from home and from the office. Holds salary and contract data. |
| File server | SMB | Shared drives for four departments. Clients are Windows laptops. |
| ERP | Thick client, database port | Installed on the laptops. Talks to a database on a fixed port. |
| Meeting-room TV | Casting protocol | Cheap smart TVs in three meeting rooms. Cannot run any agent. |

**What to do.** For each application choose one target from this list, and
justify the choice in two sentences:

- **ZTNA or reverse proxy with the policy engine** — per-application access,
  checked on every request.
- **Publish through a broker, or VDI** — the application runs in the
  datacentre and only the screen travels.
- **Keep on its own segment, reachable only from the listed sources** — the
  application cannot yet be checked per request.
- **Never on the user path** — a device that should not be able to reach users
  at all.

Then put the four applications in migration order. The first one should be the
easiest to test and to roll back.

**Deliverable.** A table: application, target, two-sentence justification,
migration order.

**Question for the log.** Which application is the hardest to move, and what
would have to be true for it to move?

**What good looks like.** Web applications move first. Protocols that do not
proxy cleanly move later and stay on a segment for longer. A TV is not a user
of anything.

---

## Part 3 — Signals (in the rule, not in the lab)

Session 10 built the device signal by hand with `posture.sh`. Tonight, use the
same four families when you check your rule from Exercise 3.

| Family | Question the policy asks | Example source |
|---|---|---|
| Identity | Who is this, which group, how strongly were they authenticated? | Identity provider |
| Device | Is the device ours, and healthy? | MDM, EDR |
| Application | Which application, which action, is it normal for this user? | The application, logs |
| Data | How sensitive is the object being opened? | Labels, classification |

**Check.** Go through your rule from Exercise 3 and tag every condition with one
of the four families. If one family has no condition at all, write a sentence
explaining why it is not needed. If you cannot explain why, add the condition.

---

## Part 4 — Migrating away from the VPN

### Exercise 5 — Decide the failure mode

**Time:** about 15 minutes.

**The situation.** The policy engine for the HR portal has an outage for
forty minutes on a working morning. Two options:

- **Fail closed.** Nobody gets in. The help desk receives calls.
- **Fail open.** Access continues on the last known decision. The business
  keeps working, and anyone who can cause an outage gets in too.

**What to do.** For each of the four applications from Exercise 4, choose fail
open or fail closed. Write one sentence of justification per application. Then
answer: is there an application where the honest answer is "it depends on the
hour of the day"? If so, write both answers and the time at which you would
switch.

**Deliverable.** Four lines in the log, and the answer to the last question.

**Question for the log.** Did any answer depend on who is asking, not on
what is being asked? Zero Trust has no room for that kind of exception unless
it is written down.

---

## Final challenge — the finance application

**Time:** about 25 minutes.

**The facts.** The finance application is a web application that holds
sensitive budget data. Staff use managed, encrypted laptops with EDR. Two
contractors use their own laptops and have no MDM enrolment. Today all of them
use the VPN, and the VPN gives them the whole office subnet.

**What to deliver** in `~/s11/ana-finance.md`:

1. **The staff rule.** Use the format from Exercise 3. Every condition
   checkable.
2. **The contractor rule.** The contractors cannot be checked for device state
   the way staff can. Write what they may reach, and how that is enforced
   (hint: think about VDI and about the contract's end date).
3. **The migration step.** Describe the pilot: which group, how long, what you
   measure, what would make you stop, and the exact condition under which the
   VPN route to this application is removed. The VPN is removed for this
   application only. It stays for everything else.
4. **The failure mode.** Fail open or fail closed, with one sentence.

**Check before you submit.** Read the rule once as a sceptic. For every
condition, ask: what system answers this, and what does it answer when the
system is down? If the answer is "a person", rewrite the condition.

**Scorecard.** One point each:

| # | Item |
|---|---|
| 01 | Five implicit trust decisions, each with a check and an assumption |
| 02 | PEP, PDP and PA named, with real owners for each |
| 03 | Two signals, each with a system that owns it |
| 04 | One rule, every condition checkable |
| 05 | Four applications classified, migration order justified |
| 06 | Failure mode decided for each application |
| 07 | Staff and contractor rules differ, and say why |
| 08 | Pilot with a stop condition and a removal condition |
| 09 | No condition depends on "careful" or "trusted" |
| 10 | Log complete: time, answer, expectation, surprise |

---

## Clean up

Keep `ana-finance.md` and `session11.log`. Keep `~/remote.md` updated. Nothing
on your machine needs to be removed tonight, because nothing on your machine
was changed.

```bash
exit                                   # closes the script log
ls -l ~/s11/ ~/remote.md
```

---

## Reading

- NIST SP 800-207, *Zero Trust Architecture* (2020). The vocabulary for
  tonight: PEP, PDP, PA, and the tenets.
- CISA, *Zero Trust Maturity Model*. Five pillars, and what "advanced" looks
  like in practice. Check the current version before you cite it.
- Google, *BeyondCorp* (papers and case study). The company that removed its
  VPN and the reasoning behind it.

Read the document, not the summary of the document. Summaries of Zero Trust are
written by people who have a product to sell.

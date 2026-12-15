# Session 12 — Cloud and hybrid infrastructure security

Shared responsibility, virtual networks, security groups, private
connectivity, workload isolation, and the same policy on both sides of a VPN
tunnel. Ten exercises and a final challenge, about two and a half hours.

No cloud account needed, and no credit card. The cloud tonight is a JSON file,
which is closer to the truth than most people are comfortable with: a cloud
network *is* a configuration document, and everything you break in it you break
by editing text.

The whole session in one sentence: **in the cloud the network is a document,
the perimeter is a policy, and the provider secures everything except the
parts you configured.**

---

## Before you start

**Scope.** The estate is invented and lives in `estate.json`. Nothing in this
session touches a real cloud provider. The addresses in the files come from the
ranges reserved for documentation, so there is nothing at the other end of
them; do not scan them anyway, and do not point any of tonight's ideas at a
cloud account you do not own. If you have a cloud account of your own and want
to compare, read-only, in the console, after class.

**Tools.** Python 3, `awk`, `sort`, a text editor. All of it is already on
your Kali.

```bash
./cloud-reach.py --help
./make-flows.py --help
```

**One log**, as in [`templates/session-log.md`](../templates/session-log.md).
For each exercise: the time, the command and its output, and one line written
*before* you run anything saying what you expect. Tonight one of the scripts
enforces that last part, so you may as well get used to it.

**Files you will produce.**

| File | What it is |
|---|---|
| `~/s12/session12.log` | the log |
| `~/s12/estate-fixed.json` | your corrected copy of the estate (exercise 7) |
| `~/s12/cloud.md` | findings, the intent table and the design review (challenge) |

```bash
mkdir -p ~/s12 && cp estate.json cloud-reach.py ~/s12/
./make-flows.py -o ~/s12/flows.log        # 840 records, the same on every machine
cd ~/s12
script -a ~/s12/session12.log
date -Is
```

**What is in the folder.**

| File | What it is |
|---|---|
| `estate.json` | one VPC, four subnets, seven instances, three buckets, a VPN to an office |
| `cloud-reach.py` | reads the estate; answers reachability one layer at a time |
| `make-flows.py` | builds `flows.log`: one hour of flow logs from that estate, 840 records. Standard library only, same bytes on every machine. Read it afterwards, and check the log's story against its author |

---

## Part 1 — Shared responsibility

### Exercise 1 — Whose job is it?

**Time:** about 15 minutes. Paper.

The provider is responsible for the security *of* the cloud. You are
responsible for security *in* the cloud. The line between the two moves
depending on what you bought.

**What to do.** Fill in the table. In each cell write **P** (provider),
**C** (customer) or **S** (shared, and then say who does which half).

| | VM you rent (IaaS) | Managed database (PaaS) | Mail and documents (SaaS) |
|---|---|---|---|
| Physical datacentre, hypervisor | | | |
| Guest operating system patches | | | |
| Database engine patches | | | |
| Network rules in front of the service | | | |
| Who has an account, and with which rights | | | |
| Encryption keys | | | |
| Classification of the data put in | | | |
| Backups, and testing the restore | | | |

**Deliverable.** The table, and the two rows that are **C** in every column.

**Question for the log.** Which cell did you want to mark **P** because it
would be convenient? Find the sentence in a provider's own shared
responsibility page that says otherwise.

**What good looks like.** Identity and data stay with the customer in every
model. "The provider takes backups" is not the same sentence as "the provider
has tested restoring *my* data to the point I need".

---

## Part 2 — Virtual networks and security groups

### Exercise 2 — Read the map

**Time:** about 10 minutes.

```bash
./cloud-reach.py map
```

**What to do.**

1. Draw the VPC: four subnets, the internet gateway, the NAT gateway, the VPN
   tunnel to the office. Put each instance in its subnet.
2. For each subnet, write whether it is public or private, and **which line of
   the estate** makes it so. Open `estate.json` and find the line.
3. One subnet's name says one thing and its route table says another. Which
   one, and which instance pays for it?

**Deliverable.** The drawing, and the answer to step 3 with the route table
entry quoted.

**Question for the log.** In session 4 a zone was something you could point at:
an interface, a cable, a namespace. What is a subnet's "zone" here, physically?

**What you should see.** A subnet is public when its route table has a default
route to an internet gateway. Not when its name says so, not when the ticket
says so. The script will mention this once. Unkindly.

---

### Exercise 3 — Seven predictions

**Time:** about 25 minutes.

`reach` answers whether a TCP connection can be established, one layer at a
time: is there an address to aim at, is there a route there, is there a route
back, does the source's security group let it out, does the destination's let
it in.

It will not answer until you pass `--expect yes` or `--expect no`. Write the
prediction in the log first, with one line of reasoning. Then run it.

```bash
./cloud-reach.py rules                 # read these first. All of them.
```

| # | From | To | Port |
|---|---|---|---|
| 1 | `internet` | `lb-1` | 443 |
| 2 | `internet` | `web-1` | 8080 |
| 3 | `internet` | `db-1` | 5432 |
| 4 | `web-1` | `db-1` | 5432 |
| 5 | `report-1` | `db-1` | 5432 |
| 6 | `lb-1` | `report-1` | 22 |
| 7 | `db-1` | `internet` | 443 |

```bash
./cloud-reach.py reach --from internet --to lb-1 --port 443 --expect yes
```

**Deliverable.** Seven rows: prediction, reasoning, result, and for every
wrong prediction the layer that surprised you.

**Question for the log.** In case 2, three layers say no. In another case only
one would have to change for the answer to flip. Which defence would you rather
be standing behind, and what is the name of that idea?

**What good looks like.** Nobody gets seven out of seven on the first attempt
without having read `rules` line by line. If you did get seven, read case 5
again and explain *which rule* let it through. It is not the one you think.

---

### Exercise 4 — What the internet can reach

**Time:** about 10 minutes.

```bash
./cloud-reach.py exposed
```

**What to do.** The script lists the open doors. It does not say which are
findings. For each row decide: intended, or a finding. For each finding write
one line with the smallest change that closes it, and what that change would
break.

**Deliverable.** A findings table: instance, port, intended or finding, fix,
what the fix breaks.

**Question for the log.** One rule has a note that starts with "temp". How
would you find out, in a real estate, how long a temporary rule has been
there, and who to ask?

**What good looks like.** Not everything open to `0.0.0.0/0` is wrong: a
website that the internet cannot reach is a brochure. A finding names the
rule, not the feeling.

---

## Part 3 — Private connectivity and workload isolation

### Exercise 5 — The bucket has no subnet

**Time:** about 15 minutes.

```bash
./cloud-reach.py storage
```

Object storage is not inside your VPC. No security group stands in front of
it. The bucket policy is the whole perimeter, and the route table only decides
which *road* your instances take to get there.

**What to do.**

1. For each of the three buckets, write who can read it, in plain words.
   "Anyone on the internet", "anyone whose request comes from these
   addresses", "this role, and only through our private endpoint".
2. `db-backups` trusts an address range. List every way a request can end up
   with a source address in that range. (Look at the `public` column of
   `map`, and remember where the NAT gateway lives.)
3. Rewrite the second statement of `db-backups` so that it trusts an
   identity and a path, not an address. Use the `finance-exports` policy as
   the model.

**Deliverable.** Three plain-words sentences, the list from step 2, and the
rewritten statement.

**Question for the log.** Session 11 ended on "location is not identity".
Which bucket policy forgot?

---

### Exercise 6 — What an instance is holding

**Time:** about 15 minutes.

```bash
./cloud-reach.py roles
```

Every instance can ask the metadata service, at `169.254.169.254`, for
temporary credentials for its role. No password: being on the instance is the
password. A web application that can be tricked into fetching a URL of the
attacker's choosing (server-side request forgery) can be tricked into fetching
that one.

**What to do.**

1. Find the instance where all three of these are true: it runs something
   the internet talks to (through the load balancer counts), its metadata
   service answers a plain GET, and its role can do more than its job.
2. Write the attack as four numbered steps, from "a request arrives at
   `lb-1`" to "the backups are downloaded". Name the bucket.
3. Write three fixes, one per layer: the metadata service, the role, the
   bucket. Say which one you would do first if you could only do one tonight,
   and why.
4. `jump-1` is not reachable from the internet. Explain in two sentences why
   its line in the output is still the most alarming one.

**Deliverable.** The four steps, the three fixes with an order, and the
answer to step 4.

**Question for the log.** `web-1` and `web-2` should be identical. They are
not. In a real estate, what would have told you?

**What good looks like.** The chain has no exploit in it. Every step is the
platform working as designed, for somebody it was not designed for.

---

### Exercise 7 — Fix it, and prove it

**Time:** about 20 minutes.

```bash
cp estate.json estate-fixed.json
nano estate-fixed.json
./cloud-reach.py -e estate-fixed.json exposed
```

**What to do.** Edit `estate-fixed.json`, with the smallest set of changes you
can defend, until all of these hold (every command with `-e estate-fixed.json`):

| # | Check | Expected |
|---|---|---|
| a | `exposed` | only `lb-1`, ports 443 and 80, plus `bastion-1` port 22 from the office egress address `198.51.100.50/32` |
| b | `reach --from internet --to db-1 --port 5432` | not reachable, and **more than one** layer says no |
| c | `reach --from web-1 --to db-1 --port 5432` | still reachable. A fix that breaks the application is an outage with a ticket number |
| d | `reach --from report-1 --to db-1 --port 5432` | not reachable |
| e | `reach --from lb-1 --to report-1 --port 22` | not reachable |
| f | `reach --from db-1 --to internet --port 443` | not reachable |
| g | `map` | no complaint about names and route tables |

Then:

```bash
diff estate.json estate-fixed.json
```

**Deliverable.** The diff, and one line per changed line saying which check it
serves.

**Question for the log.** How many lines did you change? An auditor will ask
why each one changed, and "the script was red" is not a reason.

**What good looks like.** A short diff. If you rewrote every security group,
you did not fix the estate, you replaced it, and nobody will review that on a
Friday.

---

## Part 4 — Hybrid, and seeing what happened

### Exercise 8 — The tunnel connects everything on both ends

**Time:** about 15 minutes.

```bash
./cloud-reach.py exposed --from onprem
./cloud-reach.py reach --from onprem:guest-wifi --to jump-1 --port 22 --expect no
./cloud-reach.py reach --from onprem:office --to db-1 --port 5432 --expect yes
```

(Those two `--expect` values are deliberately not the answers. Put your own.)

**What to do.**

1. Explain how a phone on the guest Wi-Fi reaches SSH on the one instance
   whose role is `*:* on *`. Which single rule made that possible, and what
   did its author believe `172.16.0.0/12` meant?
2. The office cannot reach the database even though a security group rule
   would allow it. Which layer stops it? Is that a control, or an accident?
   How would you tell the difference in an audit?
3. Fix the `sg-mgmt` rule in `estate-fixed.json` and prove it with `exposed
   --from onprem`.
4. In session 10 the guest network was kept away from the office LAN. Write
   the sentence that should have been in that design about the VPN tunnel.

**Deliverable.** The answers, and the before/after output of step 3.

**Question for the log.** A site-to-site VPN joins two networks. Whose
segmentation rules apply to a packet that crosses it: the office's, the
cloud's, both, or whichever was written by the more careful person?

---

### Exercise 9 — Read the flow log, then read what is missing

**Time:** about 20 minutes.

`flows.log` is one hour of flow logs. One record per line, fourteen columns:

```
version account interface srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
   $1      $2      $3       $4      $5      $6      $7       $8      $9     $10   $11  $12  $13      $14
```

The interface names are in `estate.json` (`eni`). Note which address the log
uses for an instance that has a public one.

```bash
# who connected to the database port from outside the VPC, and was let in
awk '$3=="eni-0d01" && $7==5432 && $13=="ACCEPT" && $4 !~ /^10\.20\./ {print $4}' flows.log | sort | uniq -c

# how much left towards one address
awk '$5=="192.0.2.99" {b+=$10} END {printf "%.0f MB\n", b/1e6}' flows.log

# what the bastion saw, by source, port and action
awk '$3=="eni-0a02" && $5=="10.20.1.20" {print $4, $7, $13}' flows.log | sort | uniq -c | sort -rn

# who used the jump host
awk '$3=="eni-0m01" && $7==22 {print $4}' flows.log | sort | uniq -c
```

**What to do.**

1. Three outside addresses reached the database. Two look like one thing and
   one looks like another. Describe both, using packet and byte counts as
   evidence.
2. The bastion shows 46 accepted connections to port 22 from one address.
   Write exactly what `ACCEPT` proves, and what it does not. Which other log
   would you need?
3. Match the jump-host sources to the on-prem networks from exercise 8.
4. Now the absences. Search the file for the metadata address, and for DNS:

   ```bash
   grep -c '169\.254\.169\.254' flows.log
   awk '$6==53 || $7==53' flows.log | wc -l
   ```

   Every instance resolved names and talked to the metadata service during
   this hour. Explain the two zeros.
5. List three more things a flow log cannot tell you about the conversation
   between `192.0.2.99` and the database.

**Deliverable.** A short timeline of the hour, with the record that supports
each line, and a list titled "not in this log".

**Question for the log.** If exercise 6's attack had happened during this
hour, which records would show it? Be honest.

**What good looks like.** `ACCEPT` means the security group let the packets
through. It does not mean a login succeeded, a query ran, or anyone noticed.
A flow log is a list of envelopes. It has never opened one.

---

### Exercise 10 — One intent, two enforcement points

**Time:** about 15 minutes. Paper, with session 4's `zones.nft` open if you
still have it.

The company wants this, everywhere:

> Only the application servers may talk to a database, on the database port.
> Administration happens from the management network, by named people, and is
> logged.

**What to do.** Fill in the table for the on-premises datacentre and for the
cloud.

| | On-premises | Cloud |
|---|---|---|
| Where the rule lives | | |
| How a "database" is identified in the rule | | |
| How an "application server" is identified | | |
| What happens when a new app server is added | | |
| Who can change the rule, and how you would know | | |
| Where the evidence of a blocked attempt goes | | |

Then write the rule twice: one `nft` line as in session 4, and one security
group rule in the estate's JSON form.

**Deliverable.** The table and the two rules.

**Question for the log.** One of your two rules identifies servers by address
and the other by membership. Which one stays true when the servers are
replaced on Thursday?

**What good looks like.** The intent is one sentence and does not mention a
product. If the two implementations drift apart, the sentence is what you
compare them to, which only works if somebody wrote it down.

---

## Final challenge — the design review

**Time:** about 25 minutes.

The company wants to move the finance reporting application (`report-1` today,
security group `sg-legacy`) into its own corner of the estate, reachable by
finance staff in the office and by nobody else.

**What to deliver** in `~/s12/cloud.md`:

1. **Findings.** The five worst things in the original `estate.json`, ranked,
   each with: the evidence (a line of the estate, or a `reach` output), the
   consequence in one sentence, and the fix.
2. **The design.** For the reporting application: which subnet and route
   table, which security group rules in each direction, which role with which
   permissions, which path to its bucket, and what the metadata service is
   allowed to answer.
3. **Access for people.** How finance staff reach it. Use the vocabulary of
   session 11: where is the enforcement point, what decides, on which
   signals. "From the office network" is not a signal; exercise 8 showed you
   who else is on the office network.
4. **Shared responsibility.** Three lines: one thing the provider does for
   this application, one thing the company must do, one thing that is shared
   and how you would stop it falling between the two.
5. **Visibility.** Which logs you turn on, where they go, and one alert you
   would write. For that alert, say what it would have caught in `flows.log`.

**Scorecard.** One point each:

| # | Item |
|---|---|
| 01 | Shared responsibility table complete, with the two rows that never move |
| 02 | Public and private decided by route table, with the line quoted |
| 03 | Seven predictions logged before the answers |
| 04 | Findings name rules, not feelings |
| 05 | A bucket policy rewritten from address to identity and path |
| 06 | The metadata chain in four steps, three fixes, one priority |
| 07 | `estate-fixed.json` passes checks a to g with a short diff |
| 08 | Guest Wi-Fi no longer reaches the jump host, with proof |
| 09 | A "not in this log" list with at least five entries |
| 10 | One intent, two rules, and which one survives Thursday |

---

## Clean up

Nothing was installed and nothing was changed outside `~/s12`.

```bash
exit                                   # closes the script log
ls -l ~/s12/
```

Keep `cloud.md`, `estate-fixed.json` and the log. They are project appendix
material, and the integrated challenge at the end of the unit will assume you
still have them.

---

## Reading

- Your provider's own shared responsibility page. All three large providers
  publish one. Read the one for the provider your company actually uses, not
  the one with the nicest diagram.
- Cloud Security Alliance, *Security Guidance for Critical Areas of Focus in
  Cloud Computing*. Long, vendor-neutral, and the source of most of the
  vocabulary.
- NIST SP 800-210, *General Access Control Guidance for Cloud Systems*.
  Short, and precise about what changes between IaaS, PaaS and SaaS.
- CIS Foundations Benchmark for your provider. A checklist is not a design,
  but it is an excellent list of the mistakes other people already made.

Check the current version of each before you cite it. Cloud documentation
ages like milk, and the provider will not tell you the page changed.

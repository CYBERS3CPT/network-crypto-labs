# Session 15 — Extra, for home

Five things that did not fit into one night. None of them is needed for the
story, and most of them are useful for your project. Same folder, and a hotel
without a plot:

```bash
cd ~/second-saturday
sudo ./s15-lab.py down        # if last night is still standing
sudo ./s15-lab.py up
sudo ./s15-lab.py load policy.csv
```

Use the `policy.csv` you corrected in step 2.

---

## A — A certificate nobody has to click through

**Time:** about 20 minutes.

```bash
./make-pki.sh
openssl verify -CAfile pki/root.pem -untrusted pki/intermediate.pem pki/pms.pem
openssl verify -CAfile pki/root.pem pki/pms.pem        # predict this one first

sudo ./s15-lab.py free pms 443
on pms openssl s_server -accept 443 -tls1_3 -www \
   -cert pki/pms.pem -cert_chain pki/intermediate.pem -key pki/pms.key \
   -groups X25519MLKEM768:X25519
```

Leave it running. In another terminal, be a receptionist:

```bash
cd ~/second-saturday
on desk openssl s_client -connect 10.40.30.30:443 -CAfile pki/root.pem \
   -servername pms.atalaia.example -verify_hostname pms.atalaia.example </dev/null
```

Find these lines in the output: the protocol, the cipher, the negotiated group,
`Verification: OK`, and the verified name.

**Now break it, four ways.** Predict the error before each one.

| Break | How | What the client says |
|---|---|---|
| Old protocol | add `-tls1_2` | `alert protocol version` |
| Wrong name | `-verify_hostname booking.atalaia.example` | `hostname mismatch` (62) |
| Unknown root | remove `-CAfile pki/root.pem` | `unable to get local issuer certificate` (20) |
| Missing intermediate | restart the server without `-cert_chain` | `unable to verify the first certificate` (21) |

**Two things to notice.**

1. In the last three, `s_client` reports the error **and connects anyway**. It
   is a diagnostic tool. Add `-verify_return_error` and it behaves like a
   client that means it. Which of the two does your hotel's software resemble?
2. The policy still decides who gets this far. Try the same command from
   `guest`. A perfect certificate on an unreachable port is defence in depth.

---

## B — Twelve years, in bytes

**Time:** about 10 minutes. Needs OpenSSL 3.5 or newer: `openssl version`.

Guest records must stay private for twelve years, and traffic recorded today can
be decrypted later. With the server from part A running, compare:

```bash
on desk openssl s_client -connect 10.40.30.30:443 -CAfile pki/root.pem </dev/null \
   2>/dev/null | grep -E 'group|handshake has'
on desk openssl s_client -connect 10.40.30.30:443 -CAfile pki/root.pem -groups X25519 </dev/null \
   2>/dev/null | grep -E 'Temp Key|handshake has'
```

The first should negotiate `X25519MLKEM768`. Add up bytes read and written for
each. The difference should be a little over 2 KB, and that is the price of not
being readable later. Per connection. Decide whether a hotel can afford it.

*OpenSSL older than 3.5?* You have no ML-KEM. Drop `-groups` from the server,
do the classical half, and write "not tested" for the rest. That is a result.

Two limits to write down. This protects the **key exchange**; the certificate
is still classical ECDSA. And the lock controller speaks TLS 1.2 and nothing newer, so
it can do none of this until it is replaced.

---

## C — Sabotage, as a game

**Time:** about 5 minutes a round. Swap seats with somebody, or let the script
do it. Stop the `openssl s_server` from part A first (Ctrl-C).

```bash
sudo ./s15-lab.py heal
sudo ./s15-lab.py load policy.csv
sudo ./s15-lab.py sabotage
```

One thing is now different. Perhaps a rule, perhaps not. Start with what you
have:

```bash
sudo ./s15-lab.py test requirements.csv
```

Then look further, with `blast`, captures and `curl`. When you have a suspect,
accuse it:

```bash
sudo ./s15-lab.py reveal --guess "guest pms 443"
sudo ./s15-lab.py heal
```

Play it at least three times. You could read the ruleset instead. On a real
Monday morning, nobody tells you there is a reason to.

**Two kinds of nothing.** The `observed` column matters here:

| Observed | What happened |
|---|---|
| `SILENCE` | nothing came back. Something on the way dropped it |
| `REFUSED` | the packet **arrived**, and nobody was listening. The firewall is innocent |

**The point.** If all your tests passed and something had still changed, your
requirements had a gap. Add the row that would have caught it. That row is worth
more than the ones that passed.

---

## D — Sign your own report

**Time:** about 15 minutes. One page for the director, that nobody can edit
behind your back.

```bash
cp report-template.md report.md         # fill it in, and delete the [brackets]

openssl genpkey -algorithm ed25519 -out my.key
openssl pkey -in my.key -pubout -out my.pub
openssl pkeyutl -sign -rawin -inkey my.key -in report.md -out report.sig
openssl pkeyutl -verify -rawin -pubin -inkey my.pub -in report.md -sigfile report.sig
```

Change one comma in `report.md` and verify again. Then think: if you send the
report, the signature and `my.pub` in the same email, what has the reader
actually proved? (Never send `my.key`. Whoever has it can be you.)

---

## E — Your own design, from session 14

If you did session 14, your two files work here too:

```bash
sudo ./s15-lab.py load ~/atalaia/policy.csv
sudo ./s15-lab.py test ~/atalaia/requirements.csv
```

If you did not, look at two lines of tonight's `policy.csv`: P03 and P07. They
pass every test, and both are debatable. What happens to the bookings if the
booking site is broken into? And to the backups, if the PMS is?

---

When you are done: `sudo ./s15-lab.py down`, and `rm -f pki/*.key my.key`.

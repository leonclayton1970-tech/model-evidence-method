# Findings in full

This page holds every attack that still ends in a clean validation, every fix and what each review found. The short account is in the [README](../README.md), under where it stands. Every probe named here can be run from `attacks/`, and what each printed when this copy was built is in `outputs/`.

## What still gets through

Each line names the probes that show it. NOT CAUGHT in an output file means the attack ended in a clean validation.

| What | Probes | Script |
|---|---|---|
| A second pair of stores has a chain of start declarations of its own. Nothing outside the stores says which one is the model's | CH5 | review_3 |
| An outcome written by hand under the validator's identity meets every condition, with or without a candidate | OB2, O2, OB1c | review_2, review_1, review_4 |
| A hold-out made after an earlier development of the same model, from that development's filed estimates, is fresh if it is declared before the next opening. The hold-out owner is trusted | OW3p | review_4 |
| The same applicants as a spent hold-out, with one value in each row nudged, are a new hold-out | HScc | review_4 |
| The owner's queries of a hold-out before its declaration, and the validator's further queries of any declared hold-out inside a session, are explained and never counted | OW4p, VL1 | review_4 |
| A listing, a read of an object's description or a read through a file protocol passes once a ledger seal lies between it and the next opening | SP1, SP2, SP3, SP4 | review_2 |
| Narrow or short losses of access records go unseen: one protocol, one identity, a stop shorter than two seconds, a setting changed and put back | HB1, HB2, D1-9, D2 | review_2, review_1 |
| A forged late record can explain a read away, and a read whose record arrives late gives a clean validation at the time | LR2, D4a | review_2, review_1 |
| Hold-out rows used as development data pass when renumbered with one value nudged | N9-6 | review_1 |
| Two queries in one transaction, one of the live hold-out and one of its copy, pass as one | H1 | review_1 |
| An identity the inventory does not know, reading a store it does not control, is outside the claim | S1 | review_1 |
| Six more routes end clean here but rest on storage behaviour the stand-in only assumes | HW2, HW3, NB1, ST1, CH4, CH8 | review_3 |

One more probe of `review_3`, HS1, still ends clean, and now for a stated reason. A development fails, its hold-out query is set aside and counted as one use, and the same rows under a new name are then used a second time. Both uses are counted against the same rows.

The scale runs add one that no probe script holds. Once the live access records have expired, a ledger segment rewritten beneath the store with every later fingerprint recomputed validates clean.

## What round eleven closed

The builders had stopped after ten rounds. On 28 December 2026 two outside readers asked for the most severe open findings to be fixed, and round eleven did that. These probes ended in a clean validation before it and are caught now.

| What it was | Now | Probes |
|---|---|---|
| The hold-out owner could be the developer, and a later start could change the owner | Fails. The owner may not be an identity any development was opened for, and the owner and the limit on uses must stay the same from start to start | OW1, OW2b |
| A hold-out could be written, read by its owner and declared after the development was opened | Fails. The hold-out must be declared before the development is opened | OW3, OW4 |
| One write by the owner stood for the table's creation | Fails. The creation must be on record as the table's first write, by the owner | HW1 |
| A second declaration of a table, written under a key that sorts first, replaced the first | Fails. The declaration that stands is the earliest by the time on record | DC3 |
| The same rows under a new name were a fresh hold-out | Fails. Declared hold-outs that share a row are one hold-out, with one history and one limit | HS1b, HS2 |
| A start declaration written by hand in the older form cut the chain | Fails. No start made under rules ten or later may be left out of the chain | CH1, CH2 |
| A record that arrived after an earlier ledger was closed was never compared | Fails. Each earlier ledger is compared with the live records again for as long as they are kept | CH7 |
| An empty answer from the live records skipped the comparison | Fails, unless the records have passed their retention | LR4a |

One more probe, OB1x, is caught now, and not because its weakness was fixed. Its hand-made record lacks the candidate that round eleven requires. The same attack with a candidate, OB1c in `review_4`, ends clean.

## What a review of round eleven then found

The builders reviewed round eleven the same day, as they had the rounds before it. That review's script is `attacks/review_4.py`. It is as the reviewer wrote it, but for one probe that reads files not in this repository, which is left out, and one closure brought up to its new form.

It found 18 attacks that ended in a clean validation. Most were near variants of the probes in the table above. One of them, TR1, was caught by round ten and let through by round eleven. 13 of the 18 are caught now as the reviewer wrote them, and 5 are in the table of what still gets through. The check in the next section then found near variants of most of the 13 that still end clean.

| What the review found | Now | Probes |
|---|---|---|
| A new start could say where the earlier ledger ended, and a first segment could begin after the start it belonged to, leaving time that no ledger held | Fails. A ledger must begin where its start declaration says | TR1, HO1 |
| A closure for a start written twice accepted a second version with a higher limit on uses | Fails. The closure must name every version, and they may differ only in their time | SC1b, SC1c |
| The limit on uses could be raised through a start made under the round ten rules | Fails. Every start in the chain is compared with the one before it | RL1b |
| A declaration written twice dropped out, which freed a spent hold-out or let a second declaration stand | Fails. The first version of a declaration stands | DC3v, HS1vb |
| The same rows with a column added or moved were a new hold-out | Fails. Rows are compared on the columns the model uses | HSca, HScb |
| A filing that was never validated, naming only its hold-out queries, bought a look at every declared hold-out | Fails. The development must have been validated and its record must name one hold-out | FU1a, FU1b |
| A hold-out spent under the round ten rules came back under round eleven | Fails. Only a development made under round eleven can be counted this way | RT1b |
| A forged late row dated before the ledger began stood for a table's creation | Fails. A late row must lie inside the ledger's own period | LT1b |

The review also removed each rule from the engine in turn. For 13 of 33 removals every test still passed, so those rules had no test of their own. Tests were added for the rules changed after the review. The rest of that list is not closed, so a passing test run does not show that every rule is in force.

## What a check of those fixes found

The fixes in the table above were then checked once, in the same way, and the check's script is `attacks/review_5.py`. The fixes do not hold. The engine was not changed again after this check. What it found is stated here as limits.

Of its 15 attacks, 13 end in a clean validation. Four of those are kinds already listed above (HStt, HStm, FU5, LT2b). The rest are new.

| What still ends clean | Gets round | Probes |
|---|---|---|
| A start declaration written by hand that names the start before it and states rules below ten is never checked as a link. Through it the limit on uses was raised to 99, three hold-out queries were left in no ledger, and a sealed segment was rewritten without its two query rows | The rules on the chain, the limit, and where a ledger begins | CH9a, CH9b, CH9c |
| A start written by hand says the earlier ledger closed after its first segment and carries the later records itself. A hold-out spent under the round ten rules is released. Round ten caught this | The rule that only a round eleven development can be counted as a failed use | RT2 |
| A failed filing names one hold-out as its table and a second hold-out's query as an object. Both queries are set aside and counted, so one filing looks at two hold-outs | The rule that the record names one hold-out | FU4a, FU4b |
| Where the first start was made under the round ten rules, a declaration written again as an empty object still drops out, and the same rows pass under a new name | The rule that a declaration's first version stands | DV1 |
| A closure names one version twice under two spellings that the store answers alike, so a second version with a higher limit stands. This needs a store that does so. The stand-in does | The rule that a closure names every version | SC1v, SC1v4 |
| A declared table that gives the outcome column another name shares no row with the same rows properly named. Round eleven as first written caught this | The comparison of rows on the model's columns | HStm |

The fixes also broke clean work that passed before them.

- A hold-out declaration with a slip in it, declared again correctly, fails every development of the model, on any hold-out and under a new start (WD4). Writing a declaration again used to void it.
- Any identity that can write among the candidates can write a development's candidate key first, or again, and the honest development fails. Setting its reads aside is a way on, and it costs one use of the hold-out (CN2).
- If the host that declares the first start is more than five seconds behind the storage system's clock, every development fails, under later starts too (WK1). This one is conditional on such a clock.

Some states the fixes were meant to close are still open.

- A record whose hold-out item lacks its request number, or an abandonment record with an incomplete item, stops every later validation, under a new start too (WM2, WM3).
- The way out for a start written twice works only if no development was validated before the second writing. One that was can no longer be validated again, and the developments after it fail (W5b).
- If the start is declared again while a development is open, that development can be neither filed nor abandoned, and no new start can be declared (WD1).

In all, 24 of the script's 27 clean-work lines fail.

The check also removed parts of each fix in turn. Seven of the twelve tests added for the fixes still pass with part of their rule removed, and the test for the limit across starts passes with that fix taken out whole.

One finding is about the stand-in alone. It does not check the form of a version name, and a name that is a path returns another file's bytes under the wrong record (F11b).

## Clean work that fails

The method also fails work that did nothing wrong. Round eleven gave three such states a way out, made the engine refuse three others, and added states of its own.

- In `review_3`, 14 clean developments run and 3 fail: W5 (a start written twice), W7a and W7x (a heartbeat gap). Each has a way out on record, with the limit on W5 that the check of the fixes found. The probes do not take it, so they still fail. In `review_4`, WX1 and WX2 take it and pass.
- W4, W6 and WV1 no longer run. The engine refuses to seal a ledger that a later start has closed, refuses a new start while a development is open under the latest one, and refuses to declare again a start that a later one has closed.
- In `review_2`, 14 probe lines still fail for clean work. Before round eleven it was 17.
- In `review_4`, 9 of 17 clean-work lines fail. Two are a development that files its candidate outside the control records, which is now a failure by rule, and the honest development after it, which passes once the first one's reads are set aside (WC1). The other seven have no way out.

Those seven are states that round eleven made.

| State | What happens | Probes |
|---|---|---|
| A record arrives late for a ledger that a later start has closed | Every development under later starts fails until the live records expire. Round ten passed this | WL1a, WL1b |
| A declared hold-out's copy can no longer be read | Every development of the model fails, on any hold-out. A hold-out cannot be undeclared | WU1a, WU1b |
| One row of a fresh hold-out equals a row of a spent one in every column the model uses | The fresh hold-out is spent | WG1 |
| An older start outside the chain was written twice | Every development fails, and a closure does not help | WS1a, WS1b |

## What round eleven costs

Every rule that lets work continue is also a rule that could be misused. These are the ones a reader should weigh.

- A failed development's hold-out query can be set aside and counted. That is one look at the hold-out for each use the start declaration allows, where round ten allowed none.
- A closure accepts a heartbeat gap, or a start written twice, on the word of two functions. If both are wrong, or act together, the gap is waved through. The outcome says which closures it relied on.
- Validation now reads every declared hold-out of the model at each validation, to compare their rows. The cost grows with the number of hold-outs, and the validation identity sees all of them. Its further reads of them inside a session are not counted.
- The hold-out owner and the limit on uses cannot change from one start to the next. There is no recorded way to change them.
- The hold-out owner is trusted more than before. Nothing stops an owner from making a hold-out that suits a model already estimated.
- The first start's ledger may begin up to five seconds after its declared time, to allow for clocks. While the live records are kept, the validation also checks that it begins at the write of the declaration.


## What an outside review found

On 28 December 2026 a different AI model reviewed this repository as first published. It reran the tests, the demonstration and the three attack scripts and got the same results. It then found faults the builders' three reviews had missed. Each one was checked against the code before anything was changed.

| What it found | Now |
|---|---|
| A development that used one month of data validates clean, the same as one that used all three. Nothing says which data should have been read | A limit of the method, stated at the top. `test_limit_a_development_on_one_month_alone_validates_clean` shows it |
| The performance figure gave tied scores different ranks, so four identical applicants scored 1.0 or 0.0 depending on row order. The right figure is 0.5. The validator's copy had the same fault, so the two agreed | Fixed. Ties share a rank, one outcome class gives no figure, and the hold-out figure is also counted a second way by separate code |
| A filed parameter that was not a number passed unless it was the first | Fixed. Every filed and re-estimated parameter must be a finite number |
| The development performance figure was never recomputed | Fixed |
| The model name and version inside a record were not compared with what it was filed as | Fixed |
| The test runner reported success when a test failed | Fixed |
| A request number made only of digits was read as decimal | Fixed. Request numbers are compared as given, and converting them is the adapter's job |
| The two requirements were not pinned | Fixed |
| The hold-out is read before the model is fitted and filed. The ledger shows the order of reads but not when the choice of model was finished | Fixed within one development. The estimates are filed as a candidate before the hold-out is queried, and the validation checks the order on record. A hold-out made after an earlier development is still open, as OW3p above |
| A result of three true flags hides history that is still unresolved. In the demonstration, 2.06 passes while 20 reads are unattributed and 8 of them have no disposition. The outcome's short lists of earlier use look only under the current start declaration | Partly fixed in round eleven. An outcome now says in one field and one line whether history is resolved, and counts the model's hold-outs and how many are spent. An outcome filed for a validation that could not be carried through leaves both empty. The short lists are unchanged |
| When the live access records return nothing, the comparison with the ledger is skipped, even for recent data | Fixed in round eleven. LR4a in `review_2` is caught |
| The key used to match a sealed record with a live one leaves out status, version, protocol and transaction | Fixed in round eleven. Records found on both sides are compared in those fields too |
| An outcome is trusted on the word of whoever can write it | Open. It is OB2 and O2 above |
| Two models in the same stores interfere, earlier segments are loaded again at every seal, and the heartbeat alone is 172,800 reads a day across two stores | Measured, not fixed. See the section on scale |
| There was no automated run of the tests on each change | Fixed. The tests and the demonstration run on every push, and a failure fails the run |
| The fit does not record whether it converged | Fixed in round eleven |

One point of that review could not be confirmed. It dates the supervisory statement to April 2026. The Bank of England's page for it is dated 17 May 2023 and shows no later version.

## Several models, a long ledger and expired records

`scale/run_scale.py` measures four things on the stand-in. Nothing in its runs does anything wrong, so every failure in them is the method's own. None of this is fixed.

- **Several models cannot share a pair of stores.** With two, four or eight models, each with its own developer and hold-outs, no development validated clean, whether the models took turns or worked at once. One model alone passes. The ledger seals every read on the stores, and a validation explains only its own model's reads. Setting the other models' reads aside by disposition rescued one development and no more, because a read by the validation identity cannot be set aside. As it stands the method needs a pair of stores for each model.
- **The ledger grows with the square of its length.** Each seal and each validation reads the earlier segments, and each of those reads is itself an access record that the next segment seals. At 120 segments about three quarters of the ledger was the engine reading its own ledger, one seal took about a second and one validation about three.
- **After the live access records expire, the ledger stands alone.** A validation then rests on the sealed ledger, and says so. A segment changed beneath the store is caught by the chain. The same change with every later fingerprint recomputed is not caught once the live records are gone, and the development validates clean again. It is caught while the live records exist. Nothing outside the stores holds the ledger's head, and whether a real retention lock would refuse such a change is not tested here.
- **The heartbeat.** One read a second in each store is about 86,000 reads a day for one store and 172,000 for two. That is a straight-line extrapolation from 20 seconds, as is the figure of about 55 MB of ledger a day for two stores.

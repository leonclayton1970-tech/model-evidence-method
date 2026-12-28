# Which data did the model see

This is a prototype of a method, with working code. It makes the storage system the sceptical third party in model validation. It lets a bank's independent validation challenge the developer's account of which data a model's development read against the storage system's own record of every read, and replicate the parameter estimation of a synthetic credit model. Whether that data covers the population the model should have been built on is a separate test, and this does not make it. It runs on a laptop. It is put here to be attacked, and it comes with the attacks that still get through.

## Who this is for

- **People who validate models at a bank.** You are the reader it was written for. The question for you is whether these are checks you would want, and which of the gaps listed below would matter most in practice.
- **Model risk management and internal audit.** It shows what evidence of the data used in development could look like when it does not rest on the developer's word.
- **People who run a bank's storage and data platforms.** The section on what a storage system must be able to do is yours. `adapters/` holds the interface an adapter has to meet and probes that test a storage system against it.
- **Anyone who likes breaking things.** Every attack that ends in a clean validation is worth knowing about.

It is not a product and it is not a finished control. Nobody should rely on it as it stands. If you find something, open an issue on this repository.

## Read this first

- It was built in December 2026 by people who work for a storage vendor, VAST Data. That is an interest. Nothing in this repository needs that vendor's product or any storage system.
- The thinking behind it is Leon Clayton's. A claim about which data a model saw should come as something a sceptic can rerun and attack, not as something to take on trust. He chose the problem and directed the work. The code was written by Claude, an AI model made by Anthropic.
- It is not finished. The five attack scripts here hold every way the builders' reviews found to get a development that should fail through validation. 41 of those attacks still end in a clean validation. The last check found that most of the newest fixes can be got round by a near variant. All of it is listed below, and you can run each one.
- The model is one logistic regression on generated data. Every hold-out comes from a generator whose settings sit beside the code, so the runs show that the rules fire, not that a first look at real data was protected.
- The store used here is a stand-in on local disk that imitates a storage system's access records. It says nothing about what a real storage system records or returns.

## The idea in one picture

![On the left, a model record written by the developer lists four items of data. On the right, a ledger of access records kept by the storage system lists five reads. Independent validation compares the two. Four match, and the fifth read was never declared, so the development fails.](docs/how-it-works.svg)

## The rule it serves

Supervisors already ask for two things that are hard to evidence. A second person must be able to rebuild the model from its documentation, and the validator must have an opinion on whether the development data is complete.

The method addresses the first, and one part of the second. It can show that the development read no data beyond what its record names. It cannot show that the data named is all the data that should have been used. The supervisory statement quoted here applies to firms with internal model approval to calculate regulatory capital requirements.

> an independent third party with the relevant expertise would be able to understand how the model operates, to identify the key model assumptions and limitations, and to replicate any parameter estimation and model results.

PRA SS1/23, Principle 3.5(a).

> an objective, unbiased, and critical opinion on ... the accuracy, relevance and completeness of the development data

PRA SS1/23, Principle 4.1(a).

## How it works

Four roles, each with its own identity and rights, and a storage system that acts as a witness none of them controls.

| Role | What it does | What it may write |
|---|---|---|
| Developer | Builds the model and files a model record that names every item of data read | The development data, the code and the model record |
| Model inventory | Opens and closes each development and seals the access records into a ledger | Inventory entries, ledger segments, dispositions and closures |
| Independent validation | Re-estimates the model with its own reviewed implementation and accounts for every read | Validation outcomes, and its acceptance of a start, a disposition or a closure |
| Hold-out owner | Writes each hold-out and states its fingerprint, which the inventory then declares | Hold-out tables |

The storage system keeps each version of the data unchanged under a retention lock, keeps a point-in-time copy of each hold-out, and records every access by every identity where no user can write.

A validation then checks the following, among other things.

1. The re-estimated parameters match the filed ones, the fit converged, and the filed code is identical to the reviewed implementation.
2. Every item the record names was really read, and every read since the ledger began is explained.
3. The parameter estimates were filed once as a candidate, among the control records, before the hold-out was queried. The hold-out was queried once, after all the development data had been read.
4. The hold-out is one the inventory declared before the development was opened. Its creation and every write are on record and are its owner's, and its owner is not a developer.
5. The hold-out has not been read outside a development that validated clean, a validation session, or its owner's check before the declaration. Declared hold-outs with the same fingerprint, or sharing a row that is equal in every column the model uses, are one hold-out with one history and one limit on uses.
6. Every ledger segment's fingerprint and its link to the one before recompute correctly. Every row lies inside its segment's interval, and a row sealed late lies inside the ledger's own period. The ledger begins where its start declaration says, and it matches the live access records field by field for as long as those are kept.
7. Each start declaration names the one before it and keeps its hold-out owner and limit on uses. No start made under rules ten or later is left out of the chain. Each earlier ledger is intact up to where the next start closed it and still matches the live records.

A read that nothing explains fails every later development until the inventory records a disposition and the validator accepts it. A hold-out read outside a development is spent, and no disposition brings it back.

Three states used to fail every later development for good. Each now has a way out that two functions must take on record, and every outcome that relies on one says so.

- **A development that failed.** Its own hold-out query can be set aside by a disposition if it was made once, its record names one hold-out, and the validator has validated the development and filed the failing outcome. It then counts as one use of the hold-out against the limit.
- **A start declaration written twice.** The inventory records a closure that names every version, and the validator accepts it. It counts only if the versions differ in nothing but their time.
- **A gap in the heartbeat.** The inventory records a closure that names the store and the interval, and the validator accepts it. For a gap under the current start the validation says in words that what was read in the gap is not on record. For a gap under an earlier start only the outcome's list of closures shows it.

A validation no longer stops on a record it cannot read. It files a failing outcome, and the developments after it can go on once that development's reads have been set aside. Some malformed records still stop every later validation, as the check of the fixes below shows.

Several of the checks and ways out above have known ways round them. They are set out under what still gets through, and nothing in this list should be read without that section.

## Run it

Tested with Python 3.12.3, numpy 2.5.5 and pyarrow 27.0.0, installed fresh from the two lines of `requirements.txt`.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tests/run_all.py            # 214 tests
.venv/bin/python demo/run_demo.py            # one whole run across two start declarations
.venv/bin/python attacks/review_1.py .       # the first review's attacks, with the builders' additions
.venv/bin/python attacks/review_2.py .       # the second review's attacks
.venv/bin/python attacks/review_3.py .       # the third review's attacks
.venv/bin/python attacks/review_4.py .       # the fourth review's attacks, on round eleven itself
.venv/bin/python attacks/review_5.py .       # a check of the fixes made after the fourth review
.venv/bin/python adapters/conformance.py     # the probes a storage system must pass, run on the stand-in
.venv/bin/python scale/run_scale.py          # several models in one pair of stores, a long ledger, expired records
```

On the workstation this copy was built on, the tests took about 25 seconds, the demonstration about 15, each attack script under a minute and the scale runs about two minutes.

The folder `outputs/` holds what each of these printed when this copy was built. Every figure on this page comes from those files.

## What the demonstration shows

`demo/run_demo.py` runs eight developments. Each line says what was expected.

| Development | What happens | Result |
|---|---|---|
| 1.01 | A clean development on hold-out A | Passes |
| 1.02 | The developer lists the development store, on hold-out B | Fails. A disposition sets it aside, and its hold-out query counts as one use of B |
| | The developer queries hold-out D outside any development | Left unexplained |
| | A second start declaration names the first, gives a reason and is accepted by the validator | |
| 2.01 | Hold-out B again | Fails. The read left unexplained under the first start is carried across the new start and has no disposition yet |
| 2.02 | Hold-out A again | Passes, the second use the start declaration allows |
| 2.03 | Hold-out A a third time | Fails. The start declaration allows two uses |
| 2.04 | The developer adds rows to hold-out C and uses the live table | Fails. The write is on record |
| 2.05 | Hold-out D | Fails. It was read outside any development under the first start, and that cannot be set aside |
| 2.06 | Hold-out E, which nobody has read | Passes |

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

### What round eleven closed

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

### What a review of round eleven then found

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

### What a check of those fixes found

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

### Clean work that fails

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

### What round eleven costs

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

## Writing an adapter for a real storage system

The engine depends wholly on the adapter's word in several places. With answers from the access records cut short and nothing to say so, a validation came out clean. So did one where an identity's reads left no records. The engine cannot notice either. The probes are there to notice them first.

- `adapters/contract.py` states every method the engine calls on a store, what each returns and what each must guarantee, with the shape of one access record.
- `adapters/conformance.py` runs 43 probes against an adapter through that contract alone. Each prints PASS or FAIL and what a failure would mean for the method. Run as it stands, it tests the stand-in, which passes all 43.
- `adapters/conformance.py --self-test` runs the probes against 50 deliberately broken stores, each with one defect, and shows that every probe fails on at least one of them.

Six things no probe can reach through the contract, and a validator must settle them another way. They are rights beyond a few refused writes, reach to the access records by another route, requests that do not pass through the adapter, retention over years or against an administrator, whether recording can stop unseen, and records the caller does not know about.

The probes found a fault in the stand-in before they were published. A read of a version that did not exist left a folder behind and no record, and one such read under a start declaration's key made the earlier history vanish from the next start. It is mended, and a broken store keeps the old behaviour so that the probe for it can fail.

## What is not here

- The adapter for the storage system the builders tested on, its five tests and the fifteen probes of its access query (Q1 to Q6, AQ1 to AQ9). Its last change has not been run on that system. Whether a real access query returns every record asked for is one of the method's largest open questions. The probes in `adapters/` ask it of any adapter, and here they have only been run on the stand-in.
- The runs on that storage system, their exported ledgers and the builders' review reports. Round eleven has not been run on that system at all.
- One probe of the third review, DG1, which needs the engine as it stood one round earlier.

## What a storage system must be able to do

The method does not depend on one product. It depends on five abilities, and a validator should confirm each on the system in front of them before trusting the result. `adapters/contract.py` is the interface an adapter has to provide, and the `LocalStore` class in `engine/store.py` is one that meets it.

1. Keep a version of an object unchanged and undeletable for a set period, whoever asks.
2. Keep a point-in-time copy of a table that later writes do not touch.
3. Record every read by every identity, with the identity, the time, the exact location and a request number, in a place no user can write to.
4. Give each identity its own rights, including outright refusals that the identity cannot lift.
5. Let a read-only role query the access records by time, so that validation needs no administrative rights.

## What it does not prove

It covers development, not use. It does not show that the data a record names is the data that should have been used. It says nothing about data quality, bias, conceptual soundness, governance or ongoing monitoring. It trusts the storage system's access records entirely. Retention over a record-keeping period of years was not tested, only imitated by removing the stand-in's records. The four roles ran from one machine and one copy of the code.

## Has this been done before

A web search on 28 December 2026 found no public work in which an independent validator checks a model developer's account of the data it used against the storage system's own access records. The parts exist separately, and two pieces of work come close.

- **Ursprung**, from IBM Research and Virginia Tech in 2020, uses the storage system's own file events to record which files a data science pipeline read and wrote. Its aim is reproducibility, with a developer who cooperates. It has no validator and no check against a declaration.
- **The European Commission's draft Annex 22 on artificial intelligence**, for medicines manufacture, asks that test data "be protected by access control and audit trail functionality logging accesses and changes to these". It does not say how those records should be compared with what the developer states.

Data lineage tools record what the developer's code or platform reports, which is the account this method tests. Signed and chained audit logs exist in the large cloud platforms, as a building block. The search was not exhaustive. Internal bank tooling and paywalled work were out of its reach. If you know of work that does this, open an issue.

## Words used

| Word | Meaning |
|---|---|
| Model record | The developer's filed statement of what was built and from which data |
| Model inventory | The bank's register of its models, and here also the function that opens and closes developments |
| Independent validation | The function that gives a critical opinion on a model, separate from those who built it |
| Parameter estimation | Fitting the model's numbers to data. To replicate it is to get the same numbers from the same data |
| Hold-out | Data kept back from development so that the finished model can be tested on cases it has not seen |
| Access record | The storage system's own note of one read or write, with who, when and what |
| Ledger | The access records sealed in consecutive segments, each carrying a fingerprint of its rows and of the segment before |
| Fingerprint | A short code computed from a file's exact contents. Any change to the file changes the code |
| Heartbeat | A small read the inventory makes every second in each controlled store, so that a stop in recording shows as a gap |
| Start declaration | The inventory's dated statement of which stores are controlled, who validates and who owns the hold-outs. The ledger begins at it |
| Disposition | The inventory's dated note on a read that nothing explains. It counts only once the validator has accepted it |
| Spent hold-out | A hold-out that has been read outside a development that validated clean |
| Reviewed implementation | The validator's own approved copy of the estimation code, fingerprinted before any development starts |
| Closure | The inventory's dated note that a known state, a start written twice or a gap in the heartbeat, is closed. It counts only once the validator has accepted it |
| Control records | The objects the roles write about the work: inventory entries, the ledger, model records, candidates and validation outcomes |
| Candidate | The parameter estimates as the developer files them before querying the hold-out |
| Round | One cycle of changes to the code followed by a review. There were eleven |

## Licence

MIT. See the `LICENSE` file. You may use, copy and change all of it.

## Sources

| What | Source |
|---|---|
| The two quotations and the roles' names | [PRA Supervisory Statement SS1/23, Model risk management principles for banks](https://www.bankofengland.co.uk/-/media/boe/files/prudential-regulation/supervisory-statement/2023/ss123.pdf), May 2023, in effect from 17 May 2024. Principles 1.2, 3.5 and 4.1 |
| Which firms the statement applies to | [PRA Policy Statement PS6/23](https://www.bankofengland.co.uk/prudential-regulation/publication/2023/may/model-risk-management-principles-for-banks), paragraph 1.2 |
| Records that can be added to but not rewritten | [Bank of England, Artificial Intelligence Consortium Report 2026](https://www.bankofengland.co.uk/report/2026/artificial-intelligence-consortium-report-2026), control C2. Workshop output, not supervisory rules |
| Ursprung | [Rupprecht and others, Improving Reproducibility of Data Science Pipelines through Transparent Provenance Capture, PVLDB 13(12), 2020](https://vldb.org/pvldb/vol13/p3354-rupprecht.pdf) |
| The draft Annex 22 and its quotation | [European Commission, Annex 22: Artificial Intelligence, consultation draft guideline](https://health.ec.europa.eu/document/download/5f38a92d-bb8e-4264-8898-ea076e926db6_en?filename=mp_vol4_chap4_annex22_consultation_guideline_en.pdf), section 6.2 |
| Every figure and every probe result on this page | The files in `outputs/`, printed by the code in this repository |

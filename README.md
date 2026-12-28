# Which data did the model see

This is a prototype of a method, with working code. It lets a bank's independent validation challenge the developer's account of which data a model's development read against the storage system's own record of every read, and replicate the parameter estimation of a synthetic credit model. Whether that data covers the population the model should have been built on is a separate test, and this does not make it. It runs on a laptop. It is put here to be attacked, and it comes with the attacks that already get through.

## Who this is for

- **People who validate models at a bank.** You are the reader it was written for. The question for you is whether these are checks you would want, and which of the gaps listed below would matter most in practice.
- **Model risk management and internal audit.** It shows what evidence of the data used in development could look like when it does not rest on the developer's word.
- **People who run a bank's storage and data platforms.** The section on what a storage system must be able to do is yours, and the stand-in store shows the whole interface an adapter needs.
- **Anyone who likes breaking things.** Every attack that ends in a clean validation is worth knowing about.

It is not a product and it is not a finished control. Nobody should rely on it as it stands. If you find something, open an issue on this repository.

## Read this first

- It was built in December 2026 by people who work for a storage vendor, VAST Data. That is an interest. Nothing in this repository needs that vendor's product or any storage system.
- The thinking behind it is Leon Clayton's. A claim about which data a model saw should come as something a sceptic can rerun and attack, not as something to take on trust. He chose the problem and directed the work. The code was written by Claude, an AI model made by Anthropic.
- The builders reviewed it three times. Each review was done by a new session of Claude that was shown the code, the evidence and the supervisors' texts, and was not shown what the builders thought of the work. That is a second look, not an independent one.
- A fourth review came from outside the project on 28 December 2026. It was made by a different AI model, of this repository as published, with no human sign-off. What it found is set out below, with what was fixed and what was not. No model validator and no supervisor has examined any of this.
- It is not finished. The last of the builders' reviews tried 21 new ways to get a development that should fail through validation, and 20 of them worked. They are listed below, and you can run each one.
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
| Model inventory | Opens and closes each development and seals the access records into a ledger | Inventory entries and ledger segments |
| Independent validation | Re-estimates the model with its own reviewed implementation and accounts for every read | Validation outcomes |
| Hold-out owner | Writes each hold-out and states its fingerprint, which the inventory then declares | Hold-out tables |

The storage system keeps each version of the data unchanged under a retention lock, keeps a point-in-time copy of each hold-out, and records every access by every identity where no user can write.

A validation then checks the following, among other things.

1. The re-estimated parameters match the filed ones, and the filed code is identical to the reviewed implementation.
2. Every item the record names was really read, and every read since the ledger began is explained.
3. The hold-out was queried once, after all the development data had been read.
4. The hold-out is one the inventory declared, only its owner wrote it, and it has not been read outside a development that validated clean.
5. Every ledger segment's fingerprint and its link to the one before recompute correctly.
6. Each start declaration names the one before it, and the earlier ledger is intact.

A read that nothing explains fails every later development until the inventory records a disposition and the validator accepts it. A hold-out read outside a clean development spends that hold-out, and no disposition brings it back.

## Run it

Tested with Python 3.12.3, numpy 2.5.5 and pyarrow 27.0.0, installed fresh from the two lines of `requirements.txt`.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tests/run_all.py            # 114 tests
.venv/bin/python demo/run_demo.py            # one whole run across two start declarations
.venv/bin/python attacks/review_1.py .       # the first review's attacks, with the builders' additions
.venv/bin/python attacks/review_2.py .       # the second review's attacks
.venv/bin/python attacks/review_3.py .       # the third review's attacks, the newest
```

On the workstation this copy was built on, the tests took about 12 seconds, the demonstration about 15 and each attack script under a minute.

The folder `outputs/` holds what each of these printed when this copy was built. Every figure on this page comes from those files.

## What the demonstration shows

`demo/run_demo.py` runs eight developments. Each line says what was expected.

| Development | What happens | Result |
|---|---|---|
| 1.01 | A clean development on hold-out A | Passes |
| 1.02 | The developer lists the development store | Fails, and is then set aside by a disposition |
| | The developer queries hold-out D outside any development | Left unexplained |
| | A second start declaration names the first, gives a reason and is accepted by the validator | |
| 2.01 | Hold-out B, which 1.02 queried before it failed | Fails. The hold-out is spent, and the unexplained read is carried across the new start |
| 2.02 | Hold-out A again | Passes, the second use the start declaration allows |
| 2.03 | Hold-out A a third time | Fails |
| 2.04 | The developer adds rows to hold-out C and uses the live table | Fails. The write is on record |
| 2.05 | Hold-out D | Fails. It was read outside a development under the first start |
| 2.06 | Hold-out E, which nobody has read | Passes |

## What still gets through

Each line names the probes that show it. NOT CAUGHT in an output file means the attack ended in a clean validation.

| What | Probes | Script |
|---|---|---|
| The same hold-out rows declared under a new name validate clean after the first is spent. A hold-out is known by its table name, not its rows | HS1, HS1b, HS2 | review_3 |
| A hold-out can be written, read by its owner and declared after the model is estimated | OW3, OW4, DC3 | review_3 |
| The hold-out owner may be the developer's own identity, and one write by the owner stands for the table's creation | OW1, OW2b, HW1 | review_3 |
| A start declaration written by hand that claims the old rules ends the chain unchecked. A second pair of stores has a chain of its own | CH1, CH2, CH5 | review_3 |
| An outcome written by hand under the validator's identity meets every condition | OB1x, OB2, O2 | review_3, review_2, review_1 |
| A listing, a read of an object's description or a read through a file protocol passes once a ledger seal lies between it and the next opening | SP1, SP2, SP3, SP4 | review_2 |
| Narrow or short losses of access records go unseen: one protocol, one identity, a stop shorter than two seconds, a setting changed and put back | HB1, HB2, D1-9, D2 | review_2, review_1 |
| A read whose record arrives late gives a clean validation at the time, and a forged late record can explain a read away | LR2, LR4a, D4a | review_2, review_1 |
| Hold-out rows used as development data pass when renumbered with one value nudged | N9-6 | review_1 |
| Two queries in one transaction, one of the live hold-out and one of its copy, pass as one | H1 | review_1 |
| An identity the inventory does not know, reading a store it does not control, is outside the claim | S1 | review_1 |
| Seven more routes end clean here but rest on storage behaviour the stand-in only assumes | HW2, HW3, NB1, ST1, CH4, CH7, CH8 | review_3 |

The method also fails work that did nothing wrong, and most of it cannot be recovered. In `review_3` 9 of 17 clean developments fail, and in `review_2` 17 probe lines do. Before the fixes that followed the outside review it was 11 of 17. Two probes of a validation that stops half way, W2a and W2b, now pass, because the record they use no longer stops the validation. A validation that stops for another reason still does what they showed. A development that fails after its hold-out query spends that hold-out, even when the failure was another party's listing, a validation that stopped or a late record. A start declared or accepted twice fails every later start.

Most of this is fixable in code. None of it has been fixed. The builders stopped after the third review because each review had found about as much as the round before it closed.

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
| The hold-out is read before the model is fitted and filed. The ledger shows the order of reads but not when the choice of model was finished | Open |
| A result of three true flags hides history that is still unresolved. In the demonstration, 2.06 passes while 20 reads are unattributed and 8 of them have no disposition. The outcome's short lists of earlier use look only under the current start declaration | Open |
| When the live access records return nothing, the comparison with the ledger is skipped, even for recent data | Open. It is LR4a in `review_2` |
| The key used to match a sealed record with a live one leaves out status, version, protocol and transaction | Open |
| An outcome is trusted on the word of whoever can write it | Open. It is OB1x and OB2 above |
| Two models in the same stores interfere, earlier segments are loaded again at every seal, and the heartbeat alone is 172,800 reads a day across two stores | Open |
| There is no automated run of the tests on each change, and the fit does not record whether it converged | Open |

One point of that review could not be confirmed. It dates the supervisory statement to April 2026. The Bank of England's page for it is dated 17 May 2023 and shows no later version.

## What is not here

- The adapter for the storage system the builders tested on, its five tests and the fifteen probes of its access query (Q1 to Q6, AQ1 to AQ9). Whether an access query returns every record asked for is one of the method's largest open questions, and nothing here tests it.
- The runs on that storage system, their exported ledgers and the three review reports.
- One probe of the third review, DG1, which needs the engine as it stood one round earlier.

## What a storage system must be able to do

The method does not depend on one product. It depends on five abilities, and a validator should confirm each on the system in front of them before trusting the result. The `LocalStore` class in `engine/store.py` is the whole interface an adapter has to provide.

1. Keep a version of an object unchanged and undeletable for a set period, whoever asks.
2. Keep a point-in-time copy of a table that later writes do not touch.
3. Record every read by every identity, with the identity, the time, the exact location and a request number, in a place no user can write to.
4. Give each identity its own rights, including outright refusals that the identity cannot lift.
5. Let a read-only role query the access records by time, so that validation needs no administrative rights.

## What it does not prove

It covers development, not use. It does not show that the data a record names is the data that should have been used. It says nothing about data quality, bias, conceptual soundness, governance or ongoing monitoring. It trusts the storage system's access records entirely. Retention over a record-keeping period of years was not tested. The four roles ran from one machine and one copy of the code.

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
| Round | One cycle of changes to the code followed by a review. There were ten |

## Licence

MIT. See the `LICENSE` file. You may use, copy and change all of it.

## Sources

| What | Source |
|---|---|
| The two quotations and the roles' names | [PRA Supervisory Statement SS1/23, Model risk management principles for banks](https://www.bankofengland.co.uk/-/media/boe/files/prudential-regulation/supervisory-statement/2023/ss123.pdf), May 2023, in effect from 17 May 2024. Principles 1.2, 3.5 and 4.1 |
| Which firms the statement applies to | [PRA Policy Statement PS6/23](https://www.bankofengland.co.uk/prudential-regulation/publication/2023/may/model-risk-management-principles-for-banks), paragraph 1.2 |
| Records that can be added to but not rewritten | [Bank of England, Artificial Intelligence Consortium Report 2026](https://www.bankofengland.co.uk/report/2026/artificial-intelligence-consortium-report-2026), control C2. Workshop output, not supervisory rules |
| Every figure and every probe result on this page | The files in `outputs/`, printed by the code in this repository |

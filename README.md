# Which data did the model see

**The developer declares. The storage witnesses. The validator replicates.**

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
- It is not finished. The five attack scripts here hold 110 attempts to get a development that should fail through validation, and 41 of them still succeed. The section on where it stands says why, and you can run each one.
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

Several of the checks and ways out above have known ways round them. Nothing in this list should be read without the section on where it stands.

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
| 1.01 | Clean, on hold-out A | Passes |
| 1.02 | The developer lists the development store | Fails |
| | The developer queries hold-out D outside any development | Nothing explains it |
| | A second start declaration, accepted by the validator | |
| 2.01 | Hold-out B again | Fails. An unexplained read is carried across the new start |
| 2.02 | Hold-out A again | Passes, as its second and last use |
| 2.03 | Hold-out A a third time | Fails |
| 2.04 | The developer adds rows to hold-out C | Fails. The write is on record |
| 2.05 | Hold-out D | Fails. It was read outside a development |
| 2.06 | Hold-out E, which nobody has read | Passes |

## Where it stands

It catches a good deal, and it is not safe to rely on. The builders reviewed it five times, each time by writing attacks, which are developments that should fail and are built to pass.

| Script | Attacks | Still end in a clean validation |
|---|---|---|
| `review_1` | 33 | 7 |
| `review_2` | 23 | 8 |
| `review_3` | 21 | 8 |
| `review_4`, on round eleven | 18 | 5 |
| `review_5`, on the fixes after it | 15 | 13 |
| All five | 110 | 41 |

Each review found about as much as the round before it had closed. The last two were reviews of fixes, and both found near variants of the fixed attacks that still worked. So the builders stopped fixing and wrote down what is open.

### Why attacks still get through

By the builders' reading, three causes account for about two thirds of the 41.

- **Nothing outside the stores holds the record.** The inventory can write a start declaration or a ledger segment by hand, and once the live access records have expired nothing contradicts it.
- **Two roles are trusted outright.** The hold-out owner can make a hold-out that suits a model already estimated. Whoever can write as the validator can write a passing outcome.
- **The witness has gaps of its own.** A loss of records shorter than two seconds, a record that arrives late, and a read sealed before the next opening all pass.

### What else is open

- **Several models cannot share a pair of stores.** With two or more, no development validated clean.
- **The ledger grows with the square of its length**, because the engine's own reads of the ledger are sealed into it.
- **Honest work can fail with no way out.** A typing slip in a hold-out declaration is one such state, and there are others.
- **The tests do not hold every rule.** With some rules removed from the engine, every test still passed.

### What a second version would need

This is the builders' view and none of it is built.

- A register outside the stores, which the inventory cannot write to, holding each start declaration and the head of each ledger.
- An outcome that does not rest on one identity's word, and a hold-out owner whose work is itself checked.
- A ledger for each model, or attribution that works across models.
- A ledger that does not record its own reading.

Every probe, every fix and what each review found is in [docs/findings.md](docs/findings.md).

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

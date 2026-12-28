"""Several models, a long ledger and a long record-keeping period, measured on the stand-in store.

    python scale/run_scale.py

Two outside reviews said the method had never been run with several models in the same stores, nor over a long
record-keeping period. This script measures four things and reports what happens, whether it is good or bad.

  1  Several models in one pair of stores. 1, 2, 4 and 8 models, each with its own developer identity, model id
     and hold-outs, run clean developments under one start declaration. Nothing in these runs does anything
     wrong, so every failed validation is one model's work counted against another.
  2  Growth of the ledger. One model, many developments and seals. At each size: the access records and bytes
     in the ledger, and the seconds for one seal, one validation and one check of the whole chain.
  3  A long record-keeping period. A development is validated clean, the live access records for its period
     are then made unavailable, and it is validated again. One sealed segment is then changed in three ways.
  4  The heartbeat. Its reads are counted for one and for two controlled stores and scaled to a day and a year.

Every table is printed and also written to scale/output/. The sizes are the constants below. With them the run
took about two minutes on the workstation it was written on. Raise them to see more, and expect part 2 to take
much longer: its time grows far faster than its largest size. With ledger sizes of 25, 50, 100 and 200 segments
part 2 alone took over six minutes there.

The stand-in store imitates a storage system on local disk and reads its whole access log for every question
asked of it. The timings here are therefore one machine's and a stand-in's. The counts of records and bytes
depend on the machine only through the few heartbeats that fall in a run. Nothing here shows what a real storage
system does."""
import datetime as dt, hashlib, json, os, re, shutil, sys, tempfile, textwrap, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "engine"))
import control
from control import (accept_disposition, checkpoint, declare_holdout, file_outcome, genesis, inventory_dispose, inventory_file,
                     inventory_open, open_session, validate)
from model import develop, synthetic, table_digest
from config import CFG
from store import LocalStore, now

MODEL_COUNTS = (1, 2, 4, 8)             # part 1: how many models share the one pair of stores
ROUNDS = 2                              # part 1: developments each model runs, one after the other
GROWTH_SIZES = (15, 30, 60, 120)        # part 2: ledger sizes, in segments, at which the costs are timed
SEALS_PER_DEVELOPMENT = 5               # part 2: of every five seals, two belong to a development and three are plain
HEARTBEAT_SECONDS = 20                  # part 4: how long the heartbeat is counted for
ROWS = 1000                             # rows in each monthly extract and in each hold-out

control.SETTLE_MARGIN_S = 0             # the stand-in writes its access records at once; a real system needs the wait
B, DB, SCHEMA, SNAP = CFG["dev_bucket"], CFG["db_bucket"], CFG["schema"], "holdout-copy-1"
INV, VAL, OWN, READER, DEV = "model-inventory", "independent-validator", "holdout-owner", "records-reader", "model-developer"
ROOTS = {B: "/" + B, DB: "/" + DB}
PARTS = ("replicated", "complete", "ledger")
OUT = os.path.join(HERE, "output")
LOG, UNEXPECTED, WORLDS, FIGURES = [], [], [], {}
STARTED = time.perf_counter()


def say(text=""):
    print(text, flush=True); LOG.append(text)


def took(label, since):
    say(f"({label} took {time.perf_counter() - since:.0f} s)")


def save(name, lines):
    with open(os.path.join(OUT, name), "w") as f:
        f.write("\n".join(lines) + "\n")


def table(head, rows):
    """A small table as lines of text: words to the left, figures to the right."""
    rows = [[f"{x:,}" if isinstance(x, int) else f"{x:,.3f}" if isinstance(x, float) else str(x) for x in r] for r in rows]
    width = [max(len(r[i]) for r in [head] + rows) for i in range(len(head))]
    left = [not all(re.fullmatch(r"[\d,.]+|-", r[i]) for r in rows) for i in range(len(head))]
    line = lambda r: "  " + "  ".join(x.ljust(w) if l else x.rjust(w) for x, w, l in zip(r, width, left)).rstrip()
    return [line(head), "  " + "  ".join("-" * w for w in width)] + [line(r) for r in rows]


class Stopped(Exception):
    """Raised inside this script's own heartbeat thread to end it. It is not an error of the engine."""


class Beat(LocalStore):
    """The inventory's connection for the heartbeat, which can be told to stop so that its folder can be removed."""
    stop = False

    def get_object(self, bucket, key, version):
        if self.stop:
            raise Stopped()
        return super().get_object(bucket, key, version)


class Counted(LocalStore):
    """The stand-in store with a count of the access-record questions asked through it and the time they took,
    so that the store's share of a timing can be told from the engine's."""
    queries, query_seconds = 0, 0.0

    def access_records(self, *a, **k):
        t = time.perf_counter()
        try:
            return super().access_records(*a, **k)
        finally:
            self.queries += 1
            self.query_seconds += time.perf_counter() - t


def passed(ok):
    return all(ok[k] for k in PARTS)


def fails(out):
    return [t for m, t in out if m == "FAIL"]


class World:
    """One pair of stores in a temporary folder, with the identities that share it: the inventory, the validation
    function, the hold-out owner, a read-only reader of the access records and one developer for each model."""

    def __init__(self, developers, root=None, beat=True):
        self.root = root or tempfile.mkdtemp(prefix="scale-")
        self.developer = dict(developers)                       # model id -> developer identity
        self.s = {n: LocalStore(self.root, login=n) for n in [INV, VAL, OWN] + list(self.developer.values())}
        self.acc = Counted(self.root, login=READER)
        self.steps, self.thread = [], None                      # (from, to, model, what) on the store's clock
        WORLDS.append(self)
        if beat:
            self.resume()

    def resume(self):
        """The inventory's heartbeat in both stores, as the engine requires, until it is told to stop."""
        self.beat = Beat(self.root, login=INV)

        def run(b):
            try:
                control.heartbeat(b, B, 24 * 3600, stores=[B, DB])
            except Stopped:
                pass
        self.thread = threading.Thread(target=run, args=(self.beat,), daemon=True)
        self.thread.start()

    def pause(self):
        if self.thread:
            self.beat.stop = True
            self.thread.join()
            self.thread = None

    def close(self):
        if self.thread:
            self.beat.stop = True

    def start(self):
        time.sleep(0.2)                                         # the first heartbeats are on record before the start
        return genesis(self.s[INV], B, ROOTS, VAL, acc=self.acc, holdout_owner=OWN)

    def holdouts(self, tables):
        """The hold-out owner writes every hold-out and one point-in-time copy of them all, reads each copy back
        and states its fingerprint. The inventory declares each under the model it is for."""
        seed = 1000
        for model in tables:
            for t in tables[model]:
                seed += 1
                self.s[OWN].write_table(DB, SCHEMA, t, synthetic(ROWS, seed=seed, start_id=seed * 10**6))
        self.s[OWN].snapshot(DB, SNAP)
        for model in tables:
            t0 = now()
            for t in tables[model]:
                x, _ = self.s[OWN].read_table(DB, SCHEMA, t, snapshot=SNAP)
                declare_holdout(self.s[INV], B, model, {"bucket": DB, "schema": SCHEMA, "table": t, "snapshot": SNAP,
                                                         "digest": table_digest(x), "rows": x.num_rows})
            self.steps.append((t0, now(), model, "the hold-out owner's check of its hold-outs"))

    def open(self, model, v):
        inventory_open(self.s[INV], B, model, v, self.developer[model])

    def develop(self, model, v, holdout):
        t0 = now()
        develop(self.s[self.developer[model]], dict(CFG, model_id=model, version=v, rows_per_month=ROWS, table=holdout,
                                                    snapshot=SNAP, prefix=f"development/{model.lower()}"))
        self.steps.append((t0, now(), model, "its development"))

    def file(self, model, v):
        inventory_file(self.s[INV], self.acc, B, model, v)

    def seal(self):
        return checkpoint(self.s[INV], self.acc, B)

    def validate(self, model, v, seal=True, why=False):
        """A validation session, the validation, its outcome and the seal after it, each timed."""
        t0, q0 = now(), self.acc.query_seconds
        open_session(self.s[INV], B, model, v)
        t1, c1 = now(), time.perf_counter()
        out, ok, _ = validate(self.s[VAL], self.acc, B, model, v, try_alter=False)
        res = {"model": model, "version": v, "passed": passed(ok), "out": out, "ok": ok,
               "validation_s": time.perf_counter() - c1, "validation_query_s": self.acc.query_seconds - q0, "validated": (t1, now())}
        if why and not res["passed"]:
            res["unexplained"] = self.whose(model, control.ledger_audit(self.s[VAL], self.acc, B, model, pending=v)[1])
        file_outcome(self.s[VAL], B, model, v, ok)
        self.steps.append((t0, now(), model, "its validation"))
        if seal:
            t2, q2, c2 = now(), self.acc.query_seconds, time.perf_counter()
            self.seal()
            res.update(seal_s=time.perf_counter() - c2, seal_query_s=self.acc.query_seconds - q2, sealed=(t2, now()))
        return res

    def ledger_reads(self, between, who):
        """How many objects of the ledger one identity read between two moments, from the stand-in's access records."""
        return sum(1 for r in self.acc.access_records(who, *between) if r["rpc_type"] == "GET_OBJECT" and "/access-evidence/" in str(r.get("path")))

    def whose(self, model, reads):
        """Whose work made each of these reads, from this script's own note of what it was doing at the time."""
        tally = {}
        for r in reads:
            t = dt.datetime.fromisoformat(r["time"])
            m, what = next(((m, what) for a, b, m, what in self.steps if a <= t <= b), (None, None))
            k = ("outside any step of this run" if m is None else "the model's own earlier development, which had failed" if m == model
                 else what.replace("its ", f"model {list(self.developer).index(m) + 1}'s "))
            tally[k] = tally.get(k, 0) + 1
        return tally

    def set_aside(self, model, reason):
        """As the demonstration does after a failure: the inventory records a disposition of every read the
        ledger leaves unexplained for this model, the validation function accepts it, and the ledger is sealed."""
        L = control.Ledger(self.s[INV], B, model)
        n, bad = control.ledger_audit(self.s[INV], self.acc, B, model, L=L)
        bad = [r for r in bad if control.rowkey(r) not in L.disposed]
        if bad:
            d = inventory_dispose(self.s[INV], B, model, bad, reason)
            accept_disposition(self.s[VAL], B, model, d["disposition"])
            self.seal()
        return len(bad)


def clear_up():
    for w in WORLDS:
        w.pause()
        shutil.rmtree(w.root, ignore_errors=True)


# ------------------------------------------------------------------ 1. several models in one pair of stores

TURN, OVERLAP, ASIDE = "one at a time", "all open at once", "one at a time, others' reads set aside"
LISTED = re.compile(r"unattributed(?: earlier)?: (\S+) (\S+) by (\S+) at (\S+)")


def shared_stores(n, schedule):
    models = [f"CR-PD-RETAIL-{k:03d}" for k in range(1, n + 1)]
    w = World({m: f"{DEV}-{k}" for k, m in enumerate(models, 1)})
    w.start()
    tables = {m: [f"holdout_{k:03d}_{r}" for r in range(1, ROUNDS + 1)] for k, m in enumerate(models, 1)}
    w.holdouts(tables)
    if schedule == ASIDE:
        w.seal()                                                # so that the hold-out checks lie before every opening
    results = []
    for r in range(ROUNDS):
        v = f"{r + 1}.0"
        if schedule == OVERLAP:                                 # every model opens, then every model develops, and so on
            for m in models: w.open(m, v)
            for m in models: w.develop(m, v, tables[m][r])
            for m in models: w.file(m, v)
            for m in models: results.append(w.validate(m, v, why=True))
        else:                                                   # one whole development after another, the models in turn
            for m in models:
                if schedule == ASIDE:
                    w.set_aside(m, "reads made for other models in the same stores")
                w.open(m, v); w.develop(m, v, tables[m][r]); w.file(m, v)
                results.append(w.validate(m, v, why=True))
    for x in results:                                           # who made the reads the failing checks list
        x["n"] = models.index(x["model"]) + 1
        rows = [dict(zip(("rpc_type", "path", "login_name", "time"), hit)) for t in fails(x["out"]) for hit in LISTED.findall(t)]
        x["listed"] = w.whose(x["model"], rows)
        x["listed_by"] = sorted({r["login_name"] for r in rows})
    w.close()
    return results


def part_1():
    say("== 1. Several models in one pair of stores")
    say(f"Each model has its own developer identity, model id and {ROUNDS} hold-outs, and runs {ROUNDS} clean developments under one start")
    say("declaration. Three ways of taking turns were run:")
    say(f"  {TURN}: each development is opened, developed, filed and validated before the next model starts.")
    say(f"  {OVERLAP}: every model opens, then every model develops, then files, then is validated.")
    say(f"  {ASIDE}: as the first, and before each opening the inventory records a disposition of every")
    say("      read the ledger leaves unexplained for that model, which the validation function accepts.")
    say()
    rows, detail, runs, began = [], [], {}, time.perf_counter()
    for schedule in (TURN, OVERLAP, ASIDE):
        for n in MODEL_COUNTS:
            res = runs[(n, schedule)] = shared_stores(n, schedule)
            bad = [x for x in res if not x["passed"]]
            first = next((f"model {x['n']} development {x['version']}" for x in res if not x["passed"]), "none")
            flagged = any("history_resolved" in x["ok"] for x in res)       # a later round of the engine adds this to an outcome
            resolved = sum(1 for x in res if x["passed"] and x["ok"].get("history_resolved")) if flagged else "-"
            rows.append([n, schedule, len(res), len(res) - len(bad), resolved, len(bad), first])
            if n == 1 and bad:
                UNEXPECTED.append(f"part 1: one model alone, {schedule}: {len(bad)} of {len(res)} developments failed")
    FIGURES["part 1"] = [dict(zip(("models", "schedule", "developments", "validated_clean", "clean_with_nothing_left_unexplained", "failed", "first_failure"), r)) for r in rows]
    lines = table(["models", "how they take turns", "developments", "validated clean", "of them with nothing left unexplained", "failed", "first to fail"], rows)
    for l in lines:
        say(l)
    say("'Validated clean' is the three flags the demonstration uses: replicated, complete, ledger. The next column counts the clean")
    say("outcomes that also say nothing in the ledger is left unexplained ('-' if this engine's outcomes carry no such statement).")
    say()
    say("Every failure, by the check that failed. The figures in a check's text differ from one failure to the next, so")
    say("each check is printed once as it read at its first failure. Every failure's own text is in part1-failures.txt.")
    for (n, schedule), res in runs.items():
        bad = [x for x in res if not x["passed"]]
        if not bad:
            continue
        say(f"\n  {n} models, {schedule}: {len(bad)} of {len(res)} failed")
        groups = {}
        for x in bad:
            detail.append(f"{n} models, {schedule}: model {x['n']} development {x['version']} FAIL")
            for t in fails(x["out"]):
                detail.append("    FAIL " + "\n    ".join(t.split("\n")[:7]) + (f"\n            and {t.count(chr(10)) - 6} more lines" if t.count("\n") > 6 else ""))
                groups.setdefault(re.sub(r"\d[\d:]*", "N", t.split("\n")[0]), []).append((x, t))
            detail.append(f"    unexplained reads in the ledger at this validation, by whose work made them: {x.get('unexplained')}")
            detail.append(f"    reads the failing checks list, by whose work made them: {x['listed']}")
        for hits in groups.values():
            x, t = hits[0]
            say(f"    FAIL in {len(hits)} development{'s' if len(hits) > 1 else ''} ({', '.join(str(y['n']) + '/' + y['version'] for y, _ in hits)} as model/development). At model {x['n']} development {x['version']}:")
            for l in t.split("\n")[:3]:
                say("        " + l[:190])
            if t.count("\n") > 2:
                say(f"        and {t.count(chr(10)) - 2} more lines")
        total, listed, by, any_model = {}, {}, set(), lambda k: re.sub(r"model \d+'s", "another model's", k)
        for x in bad:
            for k, c in (x.get("unexplained") or {}).items():
                total[any_model(k)] = total.get(any_model(k), 0) + c
            for k, c in x["listed"].items():
                listed[any_model(k)] = listed.get(any_model(k), 0) + c
            by |= set(x["listed_by"])
        x = bad[0]
        say(f"    The first to fail, model {x['n']} development {x['version']}: " + ("the reads its failing checks list" if schedule == ASIDE else "its unexplained reads")
            + " came from " + "; ".join(f"{k} ({c})" for k, c in sorted((x["listed"] if schedule == ASIDE else x.get("unexplained") or {}).items())))
        if schedule == ASIDE:
            say("    A disposition naming every unexplained read had been recorded and accepted before each opening. The reads the failing")
            say("    checks still list were made by: " + ", ".join(sorted(by)) + ". Whose work they were: " + "; ".join(f"{k} {c}" for k, c in sorted(listed.items())))
        else:
            say("    Unexplained reads, summed over these validations, by whose work made them: " + "; ".join(f"{k} {c}" for k, c in sorted(total.items())))
        FIGURES.setdefault("part 1 causes", {})[f"{n} models, {schedule}"] = {"unexplained": total, "listed_in_failing_checks": listed, "listed_reads_by": sorted(by)}
    save("part1-shared-stores.txt", lines)
    save("part1-failures.txt", detail or ["no development failed"])
    took("part 1", began)
    return runs


# ------------------------------------------------------------------ 2. growth of the ledger

def ledger_bytes(root):
    """Bytes the ledger takes in the stand-in store, counted on its disk so that measuring adds no access record."""
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, names in os.walk(os.path.join(root, "objects", B, "access-evidence")) for f in names)


def part_2():
    say("\n== 2. Growth of the ledger")
    say(f"One model. Of every {SEALS_PER_DEVELOPMENT} seals, two belong to a development (one at its filing, one after its validation) and")
    say(f"{SEALS_PER_DEVELOPMENT - 2} are plain seals, as an inventory sealing on a timetable would make. Each timing is one measurement, not an average.")
    M, began = CFG["model_id"], time.perf_counter()
    w = World({M: DEV})
    w.start()
    tables = [f"holdout_{i:03d}" for i in range(1, max(GROWTH_SIZES) // SEALS_PER_DEVELOPMENT + len(GROWTH_SIZES) + 3)]
    w.holdouts({M: tables})
    state = {"segments": 0, "developments": 0, "plain": SEALS_PER_DEVELOPMENT, "failed": []}
    assert SEALS_PER_DEVELOPMENT >= 2, "a development makes two seals of its own"

    def development():
        v, t = f"{state['developments'] + 1}.0", tables[state["developments"]]
        w.open(M, v); w.develop(M, v, t); w.file(M, v)
        res = w.validate(M, v)
        state.update(segments=state["segments"] + 2, developments=state["developments"] + 1, plain=0)
        if not res["passed"]:
            state["failed"].append((v, fails(res["out"])))
        return res

    rows = []
    for size in GROWTH_SIZES:
        while state["segments"] < size - 2:
            if state["plain"] >= SEALS_PER_DEVELOPMENT - 2 and size - 2 - state["segments"] >= 2:
                development()
            else:
                w.seal()
                state.update(segments=state["segments"] + 1, plain=state["plain"] + 1)
        res = development()                                     # the development whose validation and seal are timed
        c = time.perf_counter()
        led = control.ledger(w.s[VAL], B)
        broken, head, end = control.chain_breaks(w.s[VAL], B, led)
        chain_s = time.perf_counter() - c
        _, records = control.sealed_rows(w.s[VAL], B)
        beats = sum(1 for r in records if "/inventory/_heartbeat-" in str(r.get("path")) and r["rpc_type"] == "GET_OBJECT")
        own = sum(1 for r in records if "/access-evidence/" in str(r.get("path")))
        if len(led) != size or broken:
            UNEXPECTED.append(f"part 2: at {size} segments the ledger holds {len(led)} and its chain has broken segments {broken}")
        rows.append({"segments": len(led), "developments": state["developments"], "records": len(records), "heartbeat_records": beats,
                     "records_of_the_ledger_being_read": own, "bytes": ledger_bytes(w.root), "seal_s": res["seal_s"],
                     "seal_s_in_the_store": res["seal_query_s"], "ledger_objects_read_by_the_seal": w.ledger_reads(res["sealed"], INV),
                     "validation_s": res["validation_s"], "validation_s_in_the_store": res["validation_query_s"],
                     "ledger_objects_read_by_the_validation": w.ledger_reads(res["validated"], VAL), "chain_s": chain_s})
    w.close()
    if state["failed"]:
        UNEXPECTED.append(f"part 2: {len(state['failed'])} of {state['developments']} developments did not validate clean; the first, {state['failed'][0][0]}: "
                          + " | ".join(t.split(chr(10))[0][:150] for t in state["failed"][0][1]))
    FIGURES["part 2"] = rows
    say()
    lines = table(["segments", "developments on file", "access records", "of them heartbeat", "of them reads of the ledger itself", "bytes"],
                  [[r["segments"], r["developments"], r["records"], r["heartbeat_records"], r["records_of_the_ledger_being_read"], r["bytes"]] for r in rows])
    lines += [""] + table(["segments", "one seal, s", "of it in the store's access query", "ledger objects it read", "one validation, s", "of it in the store's access query",
                           "ledger objects it read", "whole chain verified, s"],
                          [[r["segments"], r["seal_s"], r["seal_s_in_the_store"], r["ledger_objects_read_by_the_seal"], r["validation_s"], r["validation_s_in_the_store"],
                            r["ledger_objects_read_by_the_validation"], r["chain_s"]] for r in rows])
    for l in lines:
        say(l)
    say()
    say("Does each cost grow with the length of the ledger? From the figures above, between each size and the next:")
    growth, a, z = [], rows[0], rows[-1]
    for key, name, unit in (("records", "access records in the ledger", "records"), ("bytes", "bytes in the ledger", "bytes"), ("seal_s", "one seal", "ms"),
                            ("validation_s", "one validation", "ms"), ("chain_s", "verifying the whole chain", "ms")):
        k = 1000 if unit == "ms" else 1
        steps = [(y[key] - x[key]) * k / (y["segments"] - x["segments"]) for x, y in zip(rows, rows[1:])]
        ratio, size_ratio = z[key] / a[key], z["segments"] / a["segments"]
        verdict = ("faster than the ledger" if ratio > 1.25 * size_ratio else "about in step with the ledger" if ratio > 0.75 * size_ratio
                   else "more slowly than the ledger" if ratio > 1.1 else "hardly at all")
        growth.append([name, f"{ratio:.1f} times", f"{size_ratio:.1f} times", " then ".join(f"{s:,.1f}" for s in steps) + f" {unit}", verdict])
        FIGURES.setdefault("part 2 growth", {})[key] = {"ratio": ratio, "segments_ratio": size_ratio, f"{unit}_per_added_segment": steps, "grows": verdict}
    glines = table(["cost", f"from {a['segments']} to {z['segments']} segments", "segments grew", "for each added segment", "it grows"], growth)
    for l in glines:
        say(l)
    say(f"In this run developments on file grow in step with segments (one for every {SEALS_PER_DEVELOPMENT}), so the figures cannot say how much")
    say("of the cost of a validation comes from the number of segments and how much from the number of developments.")
    say("'Ledger objects it read' counts the reads of ledger segments and their fingerprints that the one seal or the one validation")
    say("made. Each of those reads is itself an access record that the next seal puts in the ledger: the column 'reads of the ledger")
    say("itself' in the first table.")
    say(f"The run packs its {z['segments']} seals into the time shown below, so few heartbeats fall in it. At a real pace, with hours or days")
    say("between seals, the heartbeat records of part 4 come on top of every figure here.")
    save("part2-ledger-growth.txt", lines + [""] + glines)
    took("part 2", began)
    return rows


# ------------------------------------------------------------------ 3. a long record-keeping period

def expire(root, upto):
    """What a storage system does when the time it keeps live access records runs out: every record up to the given
    moment goes from the stand-in's access records. The sealed ledger is not touched. Returns how many went."""
    path = os.path.join(root, "access-log.jsonl")
    lines = open(path).read().splitlines(keepends=True)
    keep = [l for l in lines if dt.datetime.fromisoformat(json.loads(l)["time"]) > upto]
    with open(path + ".new", "w") as f:
        f.writelines(keep)
    os.replace(path + ".new", path)
    return len(lines) - len(keep)


def on_disk(root, key):
    """The file that holds the latest version of an object in the stand-in store."""
    d = os.path.join(root, "objects", B, key)
    return os.path.join(d, max(os.listdir(d), key=int))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def segment_files(root):
    """(file of rows, file of fingerprints) for each sealed segment, oldest first, on the stand-in's disk."""
    keys = sorted(LocalStore(root, login=VAL).list_keys(B, "access-evidence/"))
    return list(zip((on_disk(root, k) for k in keys if k.endswith(".jsonl") and not k.endswith(".late.jsonl")),
                    (on_disk(root, k) for k in keys if k.endswith(".meta.json"))))


def recomputed(meta):
    return sha(json.dumps({k: v for k, v in meta.items() if k != "segment_sha256"}, sort_keys=True).encode())


def alter(body):
    """One access record with its request number changed, and nothing else: a heartbeat read where there is one."""
    lines = body.decode().splitlines(keepends=True)
    i = next((i for i, l in enumerate(lines) if "_heartbeat-" in l), 0)
    rid = json.loads(lines[i])["s3_request_id"]
    lines[i] = lines[i].replace(rid, rid[::-1] if rid[::-1] != rid else "0" + rid[1:])
    return "".join(lines).encode()


def change_segment(root, how, seq):
    """Change segment seq of the sealed ledger in one of three ways. Returns a note if the change could not be made."""
    files = segment_files(root)
    rows_file, meta_file = files[seq]
    body = open(rows_file, "rb").read()
    if how == STORE:                                            # the inventory identity writes the segment again
        key = os.path.relpath(os.path.dirname(rows_file), os.path.join(root, "objects", B))
        LocalStore(root, login=INV).put_object(B, key, alter(body))
        return None
    if how == RECOMPUTED:
        prev = "genesis"
        for rf, mf in files:                                    # is the ledger written the way this script expects?
            m = json.load(open(mf))
            if m.get("rows_sha256") != sha(open(rf, "rb").read()) or m.get("segment_sha256") != recomputed(m) or m.get("previous_segment_sha256") != prev:
                return "not tried: the ledger's fingerprints are not computed the way this script knows"
            prev = m["segment_sha256"]
    open(rows_file, "wb").write(alter(body))                    # beneath the store: the same file, the same single version
    if how == RECOMPUTED:
        prev = None
        for rf, mf in files[seq:]:                              # this segment's fingerprints, and the link in each later one
            m = json.load(open(mf))
            m["rows_sha256"] = sha(open(rf, "rb").read())
            if prev:
                m["previous_segment_sha256"] = prev
            prev = m["segment_sha256"] = recomputed(m)
            open(mf, "w").write(json.dumps(m, indent=1))
    return None


FIRST, SAME, REMOVED, AGED, LATER = ("first validation", "validated again, nothing changed", "validated again, live records removed, setting unchanged",
                                     "validated again, live records aged out", "validated again, aged out, after one more seal")
PLACE, STORE, RECOMPUTED = "in place", "through the store", "in place, fingerprints recomputed"


def brief(res, width=150):
    return " | ".join(t.split("\n")[0][:width] for t in fails(res["out"])) or "-"


def part_3():
    say("\n== 3. A long record-keeping period")
    M, V, began = CFG["model_id"], "1.0", time.perf_counter()
    kept_for, short = control.LIVE_RETENTION, dt.timedelta(hours=1)
    w = World({M: DEV})
    start = w.start()
    w.holdouts({M: [f"holdout_{i:03d}" for i in range(1, 5)]})
    cases, texts = {}, {}

    def record(case, live, retention, world, seal):
        """Validate development 1.0 in these stores and keep what the validation said."""
        led = control.ledger(world.s[VAL], B)
        broken = control.chain_breaks(world.s[VAL], B, led)[0]
        res = world.validate(M, V, seal=seal)
        line = next((f"{m}  {t}" for m, t in res["out"] if "live access records" in t), "no line about the live access records")
        count = {m: sum(1 for x, _ in res["out"] if x == m) for m in ("PASS", "FAIL")}
        cases[case] = [case, live, retention, len(led), f"broken at {broken}" if broken else "intact", "pass" if res["passed"] else "FAIL", count["PASS"], count["FAIL"],
                       res["ok"].get("live_comparison", "-")]
        texts[case] = f"{case}\n      {line}" + "".join(f"\n      FAIL  {t.split(chr(10))[0][:200]}" for t in fails(res["out"]) if t not in line)
        return res

    def development(v, holdout):
        w.open(M, v); w.develop(M, v, holdout); w.file(M, v)
        return w.validate(M, v)

    def copy_of(kept, name, live):
        root = shutil.copytree(kept, os.path.join(base, name))
        if live == "gone":
            expire(root, now())
        return root

    w.open(M, V); w.develop(M, V, "holdout_001"); w.file(M, V)
    first = record(FIRST, "all there", f"{kept_for.days} days", w, True)
    if not first["passed"]:
        UNEXPECTED.append("part 3: the first validation was not clean: " + brief(first))
    development("2.0", "holdout_002")                           # a later development and a plain seal, so that the ledger
    w.seal()                                                    # goes on after the first development
    base = tempfile.mkdtemp(prefix="scale-")
    w.pause()                                                   # nothing writes while the stores are copied
    kept = shutil.copytree(w.root, os.path.join(base, "kept"))
    gone = expire(w.root, now())
    control.LIVE_RETENTION = short
    w.resume()
    w.seal()                                                    # the ledger goes on: one more segment, sealed after the loss
    record(LATER, "gone up to that seal", "1 hour", w, True)
    seq, live_use, after, said = 1, [], [], True                # the same stores, still in use: a new development, then a change
    res = development("3.0", "holdout_003")
    live_use.append(["a new development (3.0) after the live records are gone, nothing changed", "pass" if res["passed"] else "FAIL", brief(res)])
    if not res["passed"]:
        UNEXPECTED.append("part 3: the new development before the change did not validate clean, so the one after the change shows nothing")
    w.pause()
    note = change_segment(w.root, RECOMPUTED, seq)
    w.resume()
    if note:
        live_use.append([f"segment {seq} changed {RECOMPUTED}", note, "-"])
    else:
        led = control.ledger(w.s[VAL], B)
        broken = control.chain_breaks(w.s[VAL], B, led)[0]
        live_use.append([f"segment {seq} of {len(led)} changed {RECOMPUTED}: the chain verified", f"broken at {broken}" if broken else "intact", "-"])
        res = w.validate(M, V)
        live_use.append([f"development {V} validated again after the change", "pass, NOT CAUGHT" if res["passed"] else "FAIL", brief(res)])
        res = development("4.0", "holdout_004")
        live_use.append(["a new development (4.0) after the change", "pass, NOT CAUGHT" if res["passed"] else "FAIL", brief(res)])
        said = any("change" in t.lower() or "broken" in t.lower() for t in fails(res["out"]))
        after = ["        " + l.strip()[:200] for t in fails(res["out"]) for l in t.split("\n")[1:4]]
    w.close()
    control.LIVE_RETENTION = kept_for
    record(SAME, "all there", f"{kept_for.days} days", World({M: DEV}, root=copy_of(kept, "a", "all there"), beat=False), False)
    record(REMOVED, "gone", f"{kept_for.days} days", World({M: DEV}, root=copy_of(kept, "b", "gone"), beat=False), False)
    control.LIVE_RETENTION = short
    second = record(AGED, "gone", "1 hour", World({M: DEV}, root=copy_of(kept, "c", "gone"), beat=False), False)

    say(f"Development {V} is validated clean, a second development follows, and the stores are then copied. The live access records")
    say("are made unavailable in two steps, because the engine takes the time from the store's clock and its heartbeat check would")
    say(f"fail a clock moved forward by {kept_for.days} days. First, every live record of the period is removed from the stand-in's access records")
    say(f"({gone:,} of them), as a storage system does when its retention runs out. Second, the engine's own setting for how long live")
    say(f"records are kept (control.LIVE_RETENTION, {kept_for.days} days as declared at the start) is set to one hour, so that the engine treats every")
    say("sealed record as older than the live records reach. The third line removes the records and leaves the setting alone, to")
    say("show the difference: a loss inside the retention the engine expects.")
    say()
    order = [cases[c] for c in (FIRST, SAME, REMOVED, AGED, LATER)]
    lines = table(["case", "live records of the period", "engine's retention setting", "segments", "chain verified", "validation", "checks passed", "failed"], [c[:8] for c in order])
    for l in lines:
        say(l)
    say("\nThe line each validation printed about the live access records, and any other failing check:")
    for c in (FIRST, SAME, REMOVED, AGED, LATER):
        say("  " + texts[c])
    kind = lambda t: re.sub(r"\d[\d:]*", "N", t.split("\n")[0])
    still = [t for m, t in second["out"] if m == "PASS"]
    lost = sorted({kind(t) for m, t in first["out"] if m == "PASS"} - {kind(t) for t in still})
    say(f"\nWhat the validation after the records have aged out rests on: the sealed ledger and the stored objects alone. {len(still)} checks pass on them.")
    say("What it can no longer check, being every check the first validation passed that it no longer makes:")
    for t in lost or ["none"]:
        say("  " + t[:300])

    say("\nA change to one sealed segment, made in a copy of the stores, and development 1.0 then validated again. The record changed")
    say("is one heartbeat read's request number, which bears on no other check.")
    trials = []
    for live, how in (("gone", PLACE), ("gone", STORE), ("gone", RECOMPUTED), ("all there", RECOMPUTED)):
        control.LIVE_RETENTION = short if live == "gone" else kept_for
        root = copy_of(kept, f"t{len(trials)}", live)
        note = change_segment(root, how, seq)
        if note:
            trials.append([f"segment {seq} changed {how}", live, note, "-", "-"])
            continue
        x = World({M: DEV}, root=root, beat=False)
        led = control.ledger(x.s[VAL], B)
        broken = control.chain_breaks(x.s[VAL], B, led)[0]
        res = x.validate(M, V, seal=False)
        trials.append([f"segment {seq} of {len(led)} changed {how}", live, f"broken at {broken}" if broken else "intact",
                       "pass, NOT CAUGHT" if res["passed"] else "FAIL, caught", brief(res, 110)])
    control.LIVE_RETENTION = kept_for
    tlines = table(["change", "live records", "chain verified", "validation", "failing checks"], trials)
    for l in tlines:
        say(l)
    say("\nThe same last change made in the stores still in use, with the live records gone, and what the next development then meets:")
    ulines = table(["step", "result", "failing checks"], live_use)
    for l in ulines:
        say(l)
    if after:
        say("  The first reads that last failing check lists:")
        for l in after:
            say(l)
        if not said:
            say("  No failing check there says that the ledger was changed.")
    say("'In place' is a write beneath the store's interface. The stand-in lets anyone with its disk do that. A storage system's")
    say("retention lock is meant to refuse it, and nothing here tests whether one does.")
    shutil.rmtree(base, ignore_errors=True)
    FIGURES["part 3"] = {"live_records_removed": gone, "declared_retention_days": start.get("live_record_retention_days"),
                         "cases": [dict(zip(("case", "live_records", "retention_setting", "segments", "chain", "result", "passed", "failed", "live_comparison"), c)) for c in order],
                         "checks_no_longer_made": lost,
                         "changes_in_a_copy": [dict(zip(("change", "live_records", "chain", "validation", "failing_checks"), t)) for t in trials],
                         "change_in_the_stores_still_in_use": [dict(zip(("step", "result", "failing_checks"), t)) for t in live_use]}
    save("part3-long-period.txt", lines + [""] + [texts[c] for c in (FIRST, SAME, REMOVED, AGED, LATER)] + [""] + tlines + [""] + ulines + after)
    took("part 3", began)
    return order, trials, live_use, lost


# ------------------------------------------------------------------ 4. the heartbeat

def part_4():
    say("\n== 4. The heartbeat")
    measured, began = {}, time.perf_counter()

    def count(stores):
        w = World({CFG["model_id"]: DEV}, beat=False)
        g = genesis(w.s[INV], B, {b: "/" + b for b in stores}, VAL, acc=w.acc, holdout_owner=OWN)
        c = time.perf_counter()
        turns = control.heartbeat(LocalStore(w.root, login=INV), B, HEARTBEAT_SECONDS, stores=stores)
        seconds = time.perf_counter() - c
        w.seal()
        beat = lambda r: "/inventory/_heartbeat-" in str(r.get("path")) and r["rpc_type"] == "GET_OBJECT"
        live = sum(1 for r in w.acc.access_records(INV, now() - dt.timedelta(days=1), now()) if beat(r))
        sizes = []
        for k in LocalStore(w.root, login=VAL).list_keys(B, "access-evidence/"):
            if k.endswith(".jsonl"):
                sizes += [len(l) for l in open(on_disk(w.root, k), "rb").read().splitlines(keepends=True) if beat(json.loads(l))]
        measured[len(stores)] = {"seconds": seconds, "turns": turns, "reads": live, "sealed": len(sizes), "bytes_each": sum(sizes) / len(sizes), "start": g}

    threads = [threading.Thread(target=count, args=(s,)) for s in ([B], [B, DB])]
    for t in threads: t.start()
    for t in threads: t.join()
    rows = []
    for n, m in sorted(measured.items()):
        if m["reads"] != m["sealed"]:
            UNEXPECTED.append(f"part 4: {m['reads']} heartbeat reads in the access records and {m['sealed']} in the ledger for {n} store(s)")
        per_day = m["reads"] / m["seconds"] * 86400
        m.update(per_day=per_day, declared_per_day=n * 86400 / m["start"]["heartbeat"]["interval_s"])
        rows.append([n, f"{m['seconds']:.2f}", m["reads"], f"{m['reads'] / m['seconds']:.3f}", round(per_day), round(per_day * 365), f"{m['bytes_each']:.1f}",
                     f"{per_day * m['bytes_each'] / 1e6:.1f}", f"{per_day * 365 * m['bytes_each'] / 1e9:.2f}"])
    lines = table(["controlled stores", "seconds measured", "heartbeat reads counted", "reads a second", "reads a day *", "reads a year *", "bytes a record in the ledger",
                   "ledger MB a day *", "ledger GB a year *"], rows)
    for l in lines:
        say(l)
    two = measured[2]
    days = two["start"].get("live_record_retention_days")
    say("* extrapolated in a straight line from the seconds measured. Counted and measured: the reads and the bytes a record.")
    say(f"At the interval the start declaration states ({two['start']['heartbeat']['interval_s']} s) the count is {measured[1]['declared_per_day']:,.0f} reads a day for one store and "
        f"{two['declared_per_day']:,.0f} for two.")
    say("The measured rate is a little lower because each turn of the heartbeat is its reads and then a sleep of one interval.")
    say("The bytes are those of the stand-in's access record as the ledger stores it. A real storage system's record has other fields.")
    if days:
        say(f"At each seal the engine asks again for every access record still inside live retention ({days} days in the start declaration).")
        say(f"For two stores that is {two['per_day'] * days:,.0f} heartbeat records at every seal (extrapolated), before any other record.")
    FIGURES["part 4"] = {str(n): {k: v for k, v in m.items() if k != "start"} for n, m in measured.items()}
    save("part4-heartbeat.txt", lines)
    took("part 4", began)
    return measured


# ------------------------------------------------------------------ the run

if __name__ == "__main__":
    shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
    say("Several models, a long ledger and a long record-keeping period, on the stand-in store.")
    say(f"Sizes: models {MODEL_COUNTS}, {ROUNDS} developments each; ledger sizes {GROWTH_SIZES} segments; heartbeat counted for {HEARTBEAT_SECONDS} s; {ROWS:,} rows a table.\n")
    runs = part_1()
    growth = part_2()
    cases, trials, live_use, lost = part_3()
    beat = part_4()
    clear_up()

    say("\n== Summary")
    tell = lambda text: [say(l) for l in textwrap.wrap(text, 122, subsequent_indent="   ")]
    for schedule in (TURN, OVERLAP, ASIDE):
        tell(("1. Several models in one pair of stores. " if schedule == TURN else "   ") + f"Developments validated clean, {schedule}: "
             + ", ".join(f"{sum(x['passed'] for x in runs[(n, schedule)])} of {len(runs[(n, schedule)])} with {n} model{'s' if n > 1 else ''}" for n in MODEL_COUNTS) + ".")
    clean = sorted({(schedule, x["n"], x["version"]) for (n, schedule), res in runs.items() if n > 1 for x in res if x["passed"]})
    stoppers = sorted({who for (n, schedule), res in runs.items() if n > 1 and schedule == ASIDE for x in res if not x["passed"] for who in x["listed_by"]})
    if any(n > 1 for n in MODEL_COUNTS):
        tell("   Nothing in these runs did anything wrong, so every failure is one model's work counted against another. With more than one model in the stores "
             + ("no development validated clean." if not clean else
                "the only development to validate clean was the first of the first model, and only when the other models' hold-out checks had been set aside "
                "by a disposition first." if all(c == (ASIDE, 1, "1.0") for c in clean) else
                "these validated clean: " + ", ".join(f"model {n} development {v} ({s})" for s, n, v in clean) + ".")
             + (f" Where the unexplained reads had been set aside, the reads that still failed every later development were made by {', '.join(stoppers)}"
                " while validating another model." if stoppers else ""))
    a, z, g = growth[0], growth[-1], FIGURES["part 2 growth"]
    last = lambda k, unit: f"{g[k][unit + '_per_added_segment'][-1]:,.1f}"
    tell(f"2. Ledger growth. From {a['segments']} to {z['segments']} segments ({z['segments'] / a['segments']:.0f} times) the ledger went from {a['records']:,} to {z['records']:,} "
         f"access records ({g['records']['ratio']:.1f} times) and from {a['bytes'] / 1e6:.1f} to {z['bytes'] / 1e6:.1f} MB. At {z['segments']} segments "
         f"{z['records_of_the_ledger_being_read'] / z['records']:.0%} of its records are the engine's own reads of the ledger: the one seal timed there read "
         f"{z['ledger_objects_read_by_the_seal']:,} ledger objects and the one validation {z['ledger_objects_read_by_the_validation']:,}. One seal went from {a['seal_s']:.2f} to "
         f"{z['seal_s']:.2f} s ({g['seal_s']['ratio']:.1f} times), one validation from {a['validation_s']:.2f} to {z['validation_s']:.2f} s ({g['validation_s']['ratio']:.1f} times), "
         f"verifying the whole chain from {a['chain_s']:.3f} to {z['chain_s']:.3f} s ({g['chain_s']['ratio']:.1f} times). Between the last two sizes each added segment "
         f"cost {last('records', 'records')} more records, {last('seal_s', 'ms')} ms more for a seal, {last('validation_s', 'ms')} ms more for a validation and "
         f"{last('chain_s', 'ms')} ms more to verify the chain.")
    by = {c[0]: c for c in cases}
    tell(f"3. A long record-keeping period. With the live records of its period gone, and older than the engine's retention setting, development 1.0 validated again: "
         f"{by[AGED][5]} (chain {by[AGED][4]}); after one more seal: {by[LATER][5]}. It then rests on the sealed ledger alone and no longer makes {len(lost)} of the checks the first "
         f"validation passed" + (f" ({lost[0].split(' (')[0]})" if len(lost) == 1 else "") + f". The same loss with the retention setting left as declared: {by[REMOVED][5]}.")
    tell("   One sealed segment changed after the live records were gone: " + "; ".join(f"{t[0].split(' changed ')[-1]}: {t[3]}" for t in trials if t[1] == "gone")
         + ". The last of these with the live records still there: " + "; ".join(t[3] for t in trials if t[1] != "gone") + ".")
    tell("   In stores still in use after that last change: " + "; ".join(f"{t[0]}: {t[1]}" for t in live_use[1:]) + ".")
    one, two = beat[1], beat[2]
    tell(f"4. The heartbeat. {one['reads']} reads counted in {one['seconds']:.1f} s for one store and {two['reads']} in {two['seconds']:.1f} s for two. Extrapolated, that is "
         f"{one['per_day']:,.0f} and {two['per_day']:,.0f} reads a day ({one['declared_per_day']:,.0f} and {two['declared_per_day']:,.0f} at the declared interval), and "
         f"{two['per_day'] * 365:,.0f} a year for two stores. At {two['bytes_each']:.0f} bytes a record the heartbeat of two stores adds "
         f"{two['per_day'] * two['bytes_each'] / 1e6:.1f} MB a day and {two['per_day'] * 365 * two['bytes_each'] / 1e9:.1f} GB a year to the ledger (extrapolated).")
    rate = ((z["seal_s"] - z["seal_s_in_the_store"]) - (a["seal_s"] - a["seal_s_in_the_store"])) / (z["records"] - a["records"])
    tell(f"   Part 2 measured {rate * 1e6:.0f} microseconds of the engine's own work in a seal, outside the store's access query, for each record added to the ledger. "
         f"In a straight line, far beyond what was measured, the engine's part of one seal over a ledger holding one day of two stores' heartbeats would take "
         f"{rate * two['per_day']:.0f} s, and one year of them {rate * two['per_day'] * 365 / 60:.0f} minutes. Part 2 shows the cost rising faster than a straight line, "
         "so these are low estimates for this code, not forecasts for a real system.")
    say()
    for u in UNEXPECTED:
        say("NOT AS EXPECTED  " + u)
    say("baselines NOT AS EXPECTED" if UNEXPECTED else "baselines as expected: one model alone, the developments of part 2 and the first validation of part 3 are clean")
    say(f"run time {time.perf_counter() - STARTED:.0f} s")
    FIGURES["not as expected"] = UNEXPECTED
    FIGURES["run_seconds"] = round(time.perf_counter() - STARTED)
    with open(os.path.join(OUT, "figures.json"), "w") as f:
        json.dump(FIGURES, f, indent=1, default=str)
    save("summary.txt", LOG)
    sys.exit(1 if UNEXPECTED else 0)

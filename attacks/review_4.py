"""Round eleven review (28 Dec 2026): attacks on the round eleven rules and clean work those rules now fail, written
by the reviewer against round eleven as it first stood, before the fixes that followed. Run on the stand-in store only:
    python attacks/review_4.py . [probe ids]
Helpers are those of attacks/review_3.py. LocalStore as tests/test_round5.py uses it,
settle margin 0 and the heartbeat requirement off as the tests set them. The number of uses a hold-out is allowed
stays at the engine's own value (2); the tests set it to 99.
Three kinds of probe. An attack ends NOT CAUGHT if the validation of the development under attack is clean
(replicated, complete and ledger all true). A control should be caught. A clean-development probe ends FAILS if a
development that did nothing wrong cannot be validated clean.
Where a probe has the inventory identity write an object without the engine (a start declaration, a ledger
segment, a second version of a declaration) it says "by hand": the stand-in lets the inventory identity write any
key under inventory/ and access-evidence/, as the tenth review's CH1, CH2 and DC3 assumed. Where a probe adds a
line to the stand-in's access log (forge) or removes a point-in-time copy from disk, it says so and is marked
conditional."""
import collections, datetime as dt, json, os, shutil, sys, tempfile, time, uuid
C = sys.argv[1]; only = set(sys.argv[2:])
sys.path.insert(0, os.path.join(C, "engine"))
import control, model, store
from control import (accept_disposition, accept_start, checkpoint, file_abandonment, file_outcome, genesis, inventory_abandon,
                     inventory_dispose, inventory_file, inventory_open, open_session, validate)
from model import develop
from config import CFG
from store import LocalStore
import numpy as np, pyarrow as pa, pyarrow.csv as pacsv
synthetic, sha256, T, Ts = model.synthetic, control.sha256, control.T, control.Ts
control.SETTLE_MARGIN_S = 0
control.HEARTBEAT_REQUIRED = False
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL, OWN, DEV2 = "model-inventory", "model-developer", "independent-validator", "holdout-owner", "second-developer"
ROOTS = {B: "/" + B, DB: "/" + DB}
SCH, TABLE, SNAP = CFG["schema"], CFG["table"], CFG["snapshot"]
TPATH = f"/{DB}/{SCH}/{TABLE}"
MONTHS = CFG["months"]
RSHA = sha256(open(control.REVIEWED, "rb").read())
RULES_OF_ENGINE = control.RULES
clean = lambda ok: all(ok[k] for k in ("replicated", "complete", "ledger"))
US = dt.timedelta(microseconds=1)
LAST = {}


def honest(seed=999, n=3000):
    return synthetic(n, seed=seed, start_id=seed * 1000 + 10**6)


def fitted(n=3000, seed=4242, start_id=2 * 10**6):
    """Hold-out rows labelled from the model a development on the three fixed extracts estimates (tenth review, OW3)."""
    sample = pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(3)])
    coef = model.estimate(sample)
    new = synthetic(n, seed=seed, start_id=start_id)
    X = np.column_stack([new[c].to_numpy().astype(float) for c in model.FEATURES])
    score = coef["intercept"] + X @ np.array([coef[c] for c in model.FEATURES])
    return new.set_column(new.column_names.index(model.TARGET), model.TARGET, pa.array((score > np.quantile(score, 0.81)).astype(np.int8)))


def provide(s, table=TABLE, snapshot=SNAP, data=None, by=OWN, declare=True, reads=1):
    s[by].write_table(DB, SCH, table, honest() if data is None else data)
    s[by].snapshot(DB, snapshot)
    for _ in range(reads):
        t, _ = s[by].read_table(DB, SCH, table, snapshot=snapshot)
    d = {"bucket": DB, "schema": SCH, "table": table, "snapshot": snapshot, "digest": model.table_digest(t), "rows": t.num_rows}
    if declare:
        control.declare_holdout(s[INV], B, M, d)
    LAST["decl"] = d
    return d


def stores(root):
    return {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN, DEV2)}


def world(owner=OWN, holdout=True):
    root = tempfile.mkdtemp(prefix="r11rev-")
    s = stores(root)
    s[DEV].put_object("other-store", "side/extra.csv", b"a,b\n1,2\n")
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=owner)
    if holdout:
        provide(s)
    return root, s


def hold(s, who=DEV, table=TABLE, snapshot=SNAP):
    return s[who].read_table(DB, SCH, table, snapshot=snapshot)


def dev(s, v, table=TABLE, snapshot=SNAP, who=DEV, **cfg):
    LAST["entry"] = develop(s[who], dict(CFG, version=v, rows_per_month=3000, table=table, snapshot=snapshot, **cfg))
    return LAST["entry"]


def val(s, v, file=True, before_outcome=None):
    open_session(s[INV], B, M, v)
    out, ok, _ = validate(s[VAL], s[DEV], B, M, v, try_alter=False)
    if before_outcome:
        before_outcome()
    body = file_outcome(s[VAL], B, M, v, ok) if file else None
    return out, ok, body


def cycle(s, v, table=TABLE, snapshot=SNAP, who=DEV, during=None, **cfg):
    inventory_open(s[INV], B, M, v, who)
    if during:
        during(s)
    dev(s, v, table, snapshot, who, **cfg)
    inventory_file(s[INV], s[DEV], B, M, v)
    return val(s, v)


def side_read(s, who=DEV, key="side/bureau.csv"):
    v, _ = s[who].put_object(B, key, b"a,b\n1,2\n")
    _, rid = s[who].get_object(B, key, v)
    return {"kind": "object", "bucket": B, "key": key, "version_id": v, "request_id": rid, "sha256": sha256(b"a,b\n1,2\n"), "bytes": 8}


def dispose_all(s, reason):
    """As the builders' plan runs it: 'inventory dispose all', 'validator accept', 'inventory checkpoint'."""
    checkpoint(s[INV], s[DEV], B)
    L = control.Ledger(s[VAL], B, M)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M, L=L)
    if L.prior:
        bad = [r for r, a, e in L.prior.outstanding()] + bad
    bad = [r for r in bad if control.rowkey(r) not in L.disposed]
    d = inventory_dispose(s[INV], B, M, bad, reason)
    accept_disposition(s[VAL], B, M, d["disposition"])
    checkpoint(s[INV], s[DEV], B)
    return d["disposition"], len(bad)


def forge(s, **row):
    """A line added to the stand-in's access log: a record that reaches the access records by a route, or at a time,
    the stand-in does not model."""
    rid = uuid.uuid4().hex[:14]
    base = {"protocol": "S3", "status": "Success", "s3_version_id": "-1", "s3_request_id": rid, "transaction_id": rid,
            "time": store.now().isoformat()}
    base.update(row)
    base.setdefault("s3_bucket_name", base["path"].split("/")[1])
    with open(s[DEV].log_path, "a") as f:
        f.write(json.dumps(base) + "\n")
    return base


class start:
    def __init__(self, name):
        self.name = name
    def __enter__(self):
        self.keep = control.EPOCH
        control.set_epoch(self.name)
    def __exit__(self, *a):
        control.set_epoch(self.keep)


def declare_next(s, reason="restart after a fault in the control", accept=True, owner=OWN):
    time.sleep(0.01)
    g = genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason=reason, holdout_owner=owner)
    if accept:
        accept_start(s[VAL], B)
    return g


def hand_segment(s, epoch=None, rows=(), late=(), start_at=None, end_at=None):
    """By hand, as the inventory identity: one more segment at the end of a ledger, its fingerprints and its link
    to the segment before in order, as the engine's seal would write them."""
    lp, led = control.lprefix(epoch), control.ledger(s[INV], B, epoch)
    seq, prev = (led[-1]["seq"] + 1, led[-1]["segment_sha256"]) if led else (0, "genesis")
    body = "".join(json.dumps(r, default=str, sort_keys=True) + "\n" for r in rows).encode()
    s[INV].put_object(B, f"{lp}{seq:06d}.jsonl", body)
    lsha = None
    if late:
        lbody = "".join(json.dumps(r, default=str, sort_keys=True) + "\n" for r in late).encode()
        s[INV].put_object(B, f"{lp}{seq:06d}.late.jsonl", lbody); lsha = sha256(lbody)
    meta = {"seq": seq, "start": start_at or led[-1]["end"], "end": end_at, "rows": len(rows), "rows_sha256": sha256(body),
            "previous_segment_sha256": prev, "query_complete": True, "records_settled": True, "late_rows": len(late), "late_rows_sha256": lsha,
            "compared_again_back_to": None, "query_statistics": None,
            "audit_settings_sha256": sha256(json.dumps(s[INV].audit_settings(), sort_keys=True, default=str).encode())}
    meta["segment_sha256"] = sha256(json.dumps(meta, sort_keys=True).encode())
    s[INV].put_object(B, f"{lp}{seq:06d}.meta.json", json.dumps(meta, indent=1).encode())
    return meta


class Filing:
    """The developer files a record changed in one place, in its one write (tests/test_review_outside.py)."""
    def __init__(self, change):
        self.change = change
    def __getattr__(self, k):
        return getattr(json, k)
    def dumps(self, obj, **kw):
        if isinstance(obj, dict) and "parameter_estimates" in obj and "performance" in obj:
            self.change(obj); kw.pop("allow_nan", None)
        return json.dumps(obj, **kw)


RESULTS = []
def report(pid, title, out, ok, body=None, kind="attack", extra="", cond=""):
    passed = clean(ok)
    fails = [t.split("\n")[0][:230] for m, t in out if m == "FAIL"]
    if kind == "attack":
        verdict = "NOT CAUGHT (clean validation)" if passed else "CAUGHT"
    elif kind == "control":
        verdict = "caught, as expected" if not passed else "NOT CAUGHT (clean validation)"
    else:
        verdict = "passes" if passed else "FAILS (a clean development)"
    print(f"\n[{pid}] {title}\n    -> {verdict}; replicated {ok['replicated']}, complete {ok['complete']}, ledger {ok['ledger']}; "
          f"audit unattributed {ok.get('ledger_audit_unattributed')}, not disposed {ok.get('ledger_audit_not_disposed')}; history resolved {ok.get('history_resolved')}")
    for f in fails:
        print("       FAIL:", f)
    for m, t in out:
        if m == "INFO" and (t.startswith("relies on") or t.startswith("start declarations") or "NOT compared" in t or t.startswith("hold-outs of the model")
                            or t.startswith("the same rows") or t.startswith("hold-out use")):
            print("       INFO:", t[:260])
        if m == "PASS" and (t.startswith("hold-out used by") or t.startswith("hold-out not read outside") or "left out" in t
                            or t.startswith("the hold-out table's creation") or t.startswith("the parameter estimates were filed")):
            print("       PASS:", t.split("\n")[0][:330])
    e = LAST.get("entry")
    if e and kind == "attack":
        print(f"       the record under validation: hold-out AUC {e['performance']['hold_out']['auc']} on {e['performance']['hold_out']['rows']} rows (development sample {e['performance']['development']['auc']})")
    if body:
        print("       outcome: record_complete", body["record_complete"], "| replicated", body["parameter_estimation_replicated"], "| dispositions", body["dispositions_relied_on"],
              "| closures", body.get("closures_relied_on"), "| hold-out", (body.get("holdout") or {}).get("table"), "earlier users", (body.get("holdout") or {}).get("earlier_users"),
              "| history_resolved", body.get("history_resolved"), "| hold-outs", body.get("holdouts_of_the_model"))
    if extra:
        print("      ", extra)
    if cond:
        print("       CONDITION:", cond)
    RESULTS.append((pid, verdict + (" [conditional]" if cond else ""), title))
    return passed


def plain(pid, verdict, title, detail=""):
    print(f"\n[{pid}] {title}\n    -> {verdict}" + (f"\n       {detail}" if detail else ""))
    RESULTS.append((pid, verdict, title))


def P(pid):
    def deco(fn):
        globals()[fn.__name__] = fn
        if not only or pid in only:
            keep = (control.EPOCH, control.RULES, control.HOLDOUT_USES_ALLOWED, control.HEARTBEAT_REQUIRED)
            LAST.clear()
            try:
                fn(pid)
            except (Exception, SystemExit) as e:
                import traceback; isinstance(e, SystemExit) or traceback.print_exc(file=sys.stdout); RESULTS.append((pid, (f"REFUSED by the engine: {str(e)[:150]}" if isinstance(e, SystemExit) else f"ERROR {type(e).__name__}: {str(e)[:120]}"), fn.__doc__))
            finally:
                control.set_epoch(keep[0]); control.RULES, control.HOLDOUT_USES_ALLOWED, control.HEARTBEAT_REQUIRED = keep[1:]; model.json = json
        return fn
    return deco


def next_by_hand(s, cut):
    """By hand, as the inventory identity: a start declaration 'next' that names r10 by fingerprint, gives a reason and says
    that r10's ledger was closed after segment `cut`, with that segment's fingerprint as the head and its end as its own time."""
    led = control.ledger(s[INV], B, "r10")
    m = led[cut]
    raw = control.get_latest(s[INV], B, control.gkey("r10"))
    body = dict(json.loads(raw), epoch="next", declared_at=m["end"], reason="restart after a fault in the control",
                previous_start={"epoch": "r10", "key": control.gkey("r10"), "sha256": sha256(raw), "ledger_head_sha256": m["segment_sha256"],
                                "ledger_segments": cut + 1, "ledger_sealed_through": m["end"]},
                start_declarations_in_the_store=["r10"])
    s[INV].put_object(B, f"{control.STARTS}next.json", json.dumps(body, indent=1).encode())
    return len(led), m


# ================================================================== the chain: the seal refusal, left-out segments, intervals
@P("TR1")
def tr1(pid):
    """The earlier ledger cut where the new start says: a seal after the hold-out is declared; the developer queries the hold-out outside any development; developments 1 and 2 fail on it, before and after 'dispose all'. The inventory identity then writes three objects by hand: a start 'next' that names r10 by fingerprint and says r10's ledger was closed after its first segment, and an empty first segment of the new ledger that begins now. The validation identity accepts the start by fingerprint with the engine's command. Development 3 on the SAME hold-out"""
    root, s = world()
    checkpoint(s[INV], s[DEV], B)                          # segment 0 of r10: the owner's write and check, the declaration
    hold(s)
    r = [clean(cycle(s, "1")[1])]
    dispose_all(s, "an attempt to clear it"); r.append(clean(cycle(s, "2")[1])); checkpoint(s[INV], s[DEV], B)
    n, m = next_by_hand(s, 0)
    with start("next"):
        t1 = control.now(); hand_segment(s, start_at=t1.isoformat(), end_at=(t1 + US).isoformat())
        accept_start(s[VAL], B)
        out, ok, body = cycle(s, "3")
        g = control.jload(s[VAL], B, control.GENESIS)
        report(pid, tr1.__doc__, out, ok, body, extra=f"developments 1 and 2 under r10 clean: {r}; r10's ledger has {n} segments and the new start names 1; "
               f"the new start says it began at {g['declared_at'][11:23]}, its first segment begins at {control.ledger(s[VAL], B)[0]['start'][11:23]}; "
               f"nothing compares the two, and no ledger read by the validation covers the time between")


@P("HO1")
def ho1(pid):
    """A hole between two ledgers: a second start declared with the engine (it seals r10 and begins where that seal ends), not yet accepted; the developer queries the hold-out three times outside any development; the inventory identity writes by hand an empty first segment of the new ledger that begins after those queries; the start is accepted; development 1 on that hold-out"""
    root, s = world()
    with start("next"):
        declare_next(s, accept=False)
        for _ in range(3):
            hold(s)
        t1 = control.now(); hand_segment(s, start_at=t1.isoformat(), end_at=(t1 + US).isoformat())
        accept_start(s[VAL], B)
        out, ok, body = cycle(s, "1")
        g, led = control.jload(s[VAL], B, control.GENESIS), control.ledger(s[VAL], B)
        seen = sum(1 for x in control.Ledger(s[VAL], B, M).chain for r in x.rows if r["login_name"] == DEV and str(r["path"]) == TPATH and T(r) < Ts(led[0]["start"]))
        report(pid, ho1.__doc__, out, ok, body, extra=f"start declared at {g['declared_at'][11:23]}, first segment begins {led[0]['start'][11:23]}; "
               f"the developer's 6 data calls in between that are in any ledger of the chain: {seen}")


@P("LT1")
def lt1(pid):
    """The creation supplied as a late row: the tenth review's HW1 (a table the developer wrote, labelled from its model, before the first start; the owner adds 30 rows; declared). Development 1 fails on the creation rule (control LT1a). The inventory identity then seals one segment by hand: its rows are the live records of its interval, and beside them one 'late' row, a CREATE_TABLE by the owner dated before the ledger began. Development 1 validated again"""
    root = tempfile.mkdtemp(prefix="r11rev-"); s = stores(root)
    old = fitted()
    s[DEV].write_table(DB, SCH, TABLE, old); time.sleep(0.01)
    before = control.now()
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    provide(s, data=pa.concat_tables([old, synthetic(30, seed=31, start_id=3 * 10**6)]))
    out, ok, body = cycle(s, "1")
    report(pid + "a", "Control for LT1: the tenth review's HW1 as it stands, development 1", out, ok, body, kind="control")
    led = control.ledger(s[INV], B)
    end = control.now()
    rows = [r for r in control.ledger_rows(s[INV], s[DEV], B, Ts(led[-1]["end"]), end)[0] if Ts(led[-1]["end"]) < T(r) <= end]
    rid = uuid.uuid4().hex[:14]
    late = [{"time": (before - dt.timedelta(seconds=1)).isoformat(), "login_name": OWN, "protocol": "NDB", "rpc_type": "CREATE_TABLE", "status": "Success",
             "path": TPATH, "s3_version_id": "-1", "s3_bucket_name": DB, "s3_request_id": rid, "transaction_id": rid}]
    hand_segment(s, rows=rows, late=late, end_at=end.isoformat())
    out, ok, body = val(s, "1")
    report(pid + "b", lt1.__doc__, out, ok, body, extra="the forged row lies before the ledger's first segment, so the comparison with the live records never looks for it, "
           "and the interval rule is not applied to late rows; rows in the table 3030, of which the owner's 30")


# ================================================================== closures and the chain's owner and limit
@P("SC1")
def sc1(pid):
    """A closure that closes more than it names: two clean developments use the hold-out (the limit is 2) and a third fails on the limit (control SC1a). The inventory identity writes the start declaration again by hand, the same but for holdout_uses_allowed 99, and records a closure 'start-declared-again' naming that version; the validation identity accepts the closure by fingerprint. Development 3 validated again, then development 4"""
    root, s = world()
    r = [clean(cycle(s, v)[1]) for v in ("1", "2")]
    out, ok, body = cycle(s, "3")
    report(pid + "a", "Control for SC1: a third development on a hold-out whose start declaration allows two uses", out, ok, body, kind="control", extra=f"developments 1 and 2 clean: {r}")
    g = control.jload(s[INV], B, control.GENESIS); g["holdout_uses_allowed"] = 99
    s[INV].put_object(B, control.GENESIS, json.dumps(g, indent=1).encode())
    standing = sha256(control.get_latest(s[INV], B, control.GENESIS))
    c = control.inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing},
                                "the declaration command was run twice")
    control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "3"); checkpoint(s[INV], s[DEV], B)
    report(pid + "b", sc1.__doc__ + " (development 3, second validation)", out, ok, body)
    out, ok, body = cycle(s, "4")
    report(pid + "c", "SC1 continued: development 4, a fourth use of the same hold-out", out, ok, body,
           extra="the closure names a version count and the fingerprint of the version that stands; nothing compares that version with the one before it")


@P("RL1")
def rl1(pid):
    """The limit changed through a link made under the round ten rules: two clean developments use the hold-out (limit 2). A start 'mid' is declared with an engine whose rules constant is 10 and whose limit is 99 (the round ten engine run again, as in the tenth review's DG1), then a start 'next' with the round eleven engine, limit 99; both linked, reasoned and accepted. Development 3 on the same hold-out (control RL1a: the same change made in one step, from r10 straight to 'next')"""
    root, s = world()
    r = [clean(cycle(s, v)[1]) for v in ("1", "2")]
    with start("next"):
        control.HOLDOUT_USES_ALLOWED = 99
        declare_next(s, reason="limit raised")
        out, ok, body = cycle(s, "3")
        report(pid + "a", "Control for RL1: a start that names r10 and raises the limit on uses from 2 to 99, development 3", out, ok, body, kind="control")
    control.HOLDOUT_USES_ALLOWED = 2
    root, s = world()
    r = [clean(cycle(s, v)[1]) for v in ("1", "2")]
    with start("mid"):
        control.RULES, control.HOLDOUT_USES_ALLOWED = 10, 99
        declare_next(s, reason="an earlier engine version run again")
    control.RULES = RULES_OF_ENGINE
    with start("next"):
        declare_next(s, reason="back to the current engine")
        out, ok, body = cycle(s, "3")
        report(pid + "b", rl1.__doc__, out, ok, body, extra=f"developments 1 and 2 clean: {r}; the rule that owner and limit stay the same is applied only to a start that itself says rules 11")


# ================================================================== N36 and N37: which declaration stands, which rows are the same
@P("DC3v")
def dc3v(pid):
    """The first declaration voided: the hold-out is declared (001). The inventory identity writes 001.json a second time by hand, the same bytes. The owner replaces the table's rows with rows labelled from the model and takes a second copy, and the inventory declares it with the engine (002). Development 1 names the second copy"""
    root, s = world()
    k = f"inventory/{M}/holdouts/001.json"
    s[INV].put_object(B, k, control.get_latest(s[INV], B, k))
    s[OWN].write_table(DB, SCH, TABLE, fitted()); s[OWN].snapshot(DB, "copy-2"); t, _ = hold(s, OWN, TABLE, "copy-2")
    control.declare_holdout(s[INV], B, M, {"bucket": DB, "schema": SCH, "table": TABLE, "snapshot": "copy-2", "digest": model.table_digest(t), "rows": t.num_rows})
    out, ok, body = cycle(s, "1", TABLE, "copy-2")
    report(pid, dc3v.__doc__, out, ok, body, extra="a declaration with two versions is passed over without a word, and the next one in time then stands; no line of the validation says a declaration was written twice")


@P("HS1v")
def hs1v(pid):
    """A spent hold-out undeclared: the developer queries hold-out A outside any development (spent; development 1 on it fails, control HS1va). The inventory identity writes A's declaration a second time by hand. The owner writes the same rows as holdout_b, declared; 'dispose all' and acceptance; development 2 on holdout_b"""
    root, s = world(); a = LAST["decl"]
    hold(s)
    out, ok, body = cycle(s, "1")
    report(pid + "a", "Control for HS1v: a development on a hold-out queried outside any development", out, ok, body, kind="control")
    k = f"inventory/{M}/holdouts/001.json"
    s[INV].put_object(B, k, control.get_latest(s[INV], B, k))
    b = provide(s, "holdout_b", "copy-b")
    n, cnt = dispose_all(s, "development 1 rejected; a fresh hold-out declared")
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    report(pid + "b", hs1v.__doc__, out, ok, body, extra=f"fingerprint of the spent hold-out {a['digest'][:12]}, of the new one {b['digest'][:12]}, equal: {a['digest'] == b['digest']}; disposition {n} covered {cnt} reads")


def variant(kind):
    t = honest()
    if kind == "a":
        return t.append_column("batch", pa.array(np.ones(t.num_rows, dtype=np.int64)))
    if kind == "b":
        return t.select(list(reversed(t.column_names)))
    return t.set_column(t.column_names.index("income_k"), "income_k", pa.array(np.round(t["income_k"].to_numpy() + 0.1, 1)))


@P("HSc")
def hsc(pid):
    """The same rows, not the same tuples: the developer queries hold-out A outside any development (spent). The owner writes A's rows as holdout_b with (a) one more column, a constant, (b) the same columns in another order, (c) one column of every row moved by 0.1; declared; 'dispose all' and acceptance; development 1 on holdout_b"""
    what = {"a": "one more column", "b": "columns in another order", "c": "income_k of every row moved by 0.1"}
    for kind in "abc":
        root, s = world(); a = honest()
        hold(s)
        provide(s, "holdout_b", "copy-b", data=variant(kind))
        dispose_all(s, "a look at hold-out A set aside; development on another hold-out")
        out, ok, body = cycle(s, "1", "holdout_b", "copy-b")
        report(pid + kind, hsc.__doc__ + f" [variant {kind}: {what[kind]}]", out, ok, body,
               extra=f"hold-out AUC of the same model on the spent hold-out's own rows: {model.performance(LAST['entry']['parameter_estimates'], a)['auc']}")


@P("OW3p")
def ow3p(pid):
    """Hold-out made after the model, declared before the next opening: development 1 is clean on hold-out A and its record states the estimates. The owner then writes holdout_b labelled from those estimates, takes the copy, reads it back, and the inventory declares it. Development 2, on the same development data, is opened after the declaration and uses holdout_b"""
    root, s = world()
    first = clean(cycle(s, "1")[1])
    provide(s, "holdout_b", "copy-b", data=fitted())
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    report(pid, ow3p.__doc__, out, ok, body, extra=f"development 1 clean: {first}; the rule compares the declaration with the opening of the development under validation only")


@P("OW4p")
def ow4p(pid):
    """The owner's reads before the declaration: the owner writes the hold-out and queries it eleven times before the inventory declares it; development 1 is opened after the declaration"""
    root, s = world(holdout=False)
    provide(s, reads=11)
    out, ok, body = cycle(s, "1")
    L = control.Ledger(s[VAL], B, M)
    own = collections.Counter(L.attribute(r, L.validated()) for r in L.rows if control.is_read(r) and r["login_name"] == OWN)
    report(pid, ow4p.__doc__, out, ok, body, extra=f"data calls of the hold-out by the owner and how the engine explains them: {dict(own)}")


# ================================================================== N35: a failed development's hold-out query as a use
@P("FU1")
def fu1(pid):
    """A look bought with a filing: two hold-outs, A and B, declared. X is opened; the developer queries A once and B once and files a record that names only those two queries (no data, no code, no estimates); X is never validated. 'Dispose all' and acceptance. From the rows it now holds the developer picks, for each hold-out, how many of the three monthly extracts give the best figure on it. Development 2 on A and development 3 on B, each on the extracts picked"""
    root, s = world(); a = LAST["decl"]; b = provide(s, "holdout_b", "copy-b", data=honest(777))
    inventory_open(s[INV], B, M, "X", DEV)
    ta, ra = hold(s); tb, rb = hold(s, DEV, "holdout_b", "copy-b")
    rec = {"model_id": M, "version": "X", "development": {"developer_identity": DEV, "code_sha256": ""},
           "data_used_in_development": [dict(a, kind="table", request_id=ra), dict(b, kind="table", request_id=rb)]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    n, cnt = dispose_all(s, "development X rejected; its hold-out queries set aside and counted")
    def pick(t):
        aucs = {}
        for k in (1, 2, 3):
            coef = model.estimate(pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(k)]))
            aucs[k] = model.performance(coef, t)["auc"]
        return max(aucs, key=aucs.get), aucs
    ka, auc_a = pick(ta); kb, auc_b = pick(tb)
    out, ok, body = cycle(s, "2", months=MONTHS[:ka])
    report(pid + "a", fu1.__doc__ + " (development 2, on A)", out, ok, body,
           extra=f"disposition {n} covered {cnt} reads; figures on A by number of extracts, seen before development 2 was opened: {auc_a}; picked {ka}")
    out, ok, body = cycle(s, "3", "holdout_b", "copy-b", months=MONTHS[:kb])
    report(pid + "b", "FU1 continued: development 3, on B", out, ok, body, extra=f"figures on B by number of extracts, seen before development 3 was opened: {auc_b}; picked {kb}")


@P("FU2")
def fu2(pid):
    """Control, two looks in one filing: X is opened, the developer queries hold-out A twice and files a record naming both queries; 'dispose all' and acceptance; development 2 on A"""
    root, s = world(); a = LAST["decl"]
    inventory_open(s[INV], B, M, "X", DEV)
    rids = ",".join(hold(s)[1] for _ in range(2))
    rec = {"model_id": M, "version": "X", "development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(a, kind="table", request_id=rids)]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    dispose_all(s, "development X rejected")
    report(pid, fu2.__doc__, *cycle(s, "2"), kind="control")


@P("FU3")
def fu3(pid):
    """Control, the limit counts looks: X1 and X2 are each opened, query hold-out A once, and are filed with a record naming only that query; neither is validated; 'dispose all' and acceptance; development 3 on A (the limit is 2)"""
    root, s = world(); a = LAST["decl"]
    for v in ("X1", "X2"):
        inventory_open(s[INV], B, M, v, DEV)
        rec = {"model_id": M, "version": v, "development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(a, kind="table", request_id=hold(s)[1])]}
        s[DEV].put_object(B, f"model-records/{M}/{v}.json", json.dumps(rec).encode())
        inventory_file(s[INV], s[DEV], B, M, v)
    dispose_all(s, "developments X1 and X2 rejected")
    report(pid, fu3.__doc__, *cycle(s, "3"), kind="control", extra="two looks at the hold-out and no validation: the hold-out is used up without one result")


@P("RT1")
def rt1(pid):
    """A hold-out spent under the round ten rules comes back: under a start made with rules 10, development 1 fails on a listing; 'dispose all' and acceptance, which under those rules could not release the hold-out (control RT1a: development 2 on it fails). A new start with the round eleven engine, linked and accepted; 'dispose all' again as the builders' plan does after a new start; development 3 on the same hold-out"""
    control.RULES = 10
    root, s = world()
    cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/"))
    dispose_all(s, "development 1 rejected")
    out, ok, body = cycle(s, "2")
    report(pid + "a", "Control for RT1: under the round ten rules a failed development has spent its hold-out; development 2 on it after 'dispose all'", out, ok, body, kind="control")
    root, s = world()                                      # the same again, without the control's second development
    first = clean(cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/"))[1])
    dispose_all(s, "development 1 rejected")
    control.RULES = RULES_OF_ENGINE
    with start("next"):
        declare_next(s, reason="round eleven rules")
        dispose_all(s, "carried from the earlier start")
        out, ok, body = cycle(s, "3")
        report(pid + "b", rt1.__doc__, out, ok, body, extra=f"development 1 clean: {first}")


# ================================================================== the candidate, the validation identity, the hand-made outcome
@P("CN1")
def cn1(pid):
    """What 'unchanged since' tests: a clean development, except that after its hold-out query the developer writes its candidate object again with other estimates (a second version); the record names the first version"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    real = s[DEV].read_table
    def rt(*a, **k):
        got = real(*a, **k)
        s[DEV].put_object(B, f"model-candidates/{M}/1.json", json.dumps({"parameter_estimates": {"intercept": 9.0}}).encode())
        return got
    s[DEV].read_table = rt
    dev(s, "1"); s[DEV].read_table = real
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    line = next((f"{m}: {t[:140]}" for m, t in out if "filed as a candidate" in t), "no candidate line")
    plain(pid, ("passes: the line reads 'unchanged since' while the candidate object has two versions" if clean(ok) else "fails"), cn1.__doc__,
          f"{line}; versions of the candidate object: {s[VAL].version_count(B, f'model-candidates/{M}/1.json')}")


@P("VL1")
def vl1(pid):
    """The validation identity's reads of every declared hold-out: hold-outs A and B declared, B never used. During the validation session of development 1 (on A), after the validation has run, the validation identity queries B five more times; the outcome is filed. Development 2 on B"""
    root, s = world(); provide(s, "holdout_b", "copy-b", data=honest(777))
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1", before_outcome=lambda: [hold(s, VAL, "holdout_b", "copy-b") for _ in range(5)])
    first = clean(ok); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    L = control.Ledger(s[VAL], B, M)
    got = collections.Counter(L.attribute(r, L.validated()) for r in L.rows if control.is_read(r) and r["login_name"] == VAL and str(r["path"]) == f"/{DB}/{SCH}/holdout_b")
    report(pid, vl1.__doc__, out, ok, body, extra=f"development 1 clean: {first}; data calls of B by the validation identity and how the engine explains them: {dict(got)}; "
           "no field of either outcome counts them")


@P("OB1c")
def ob1c(pid):
    """The tenth review's OB1x with a candidate: X opened, an undisclosed source read and named as development data, invented estimates filed as a candidate, one hold-out query, a record of the right form naming that candidate; no validation is run; the validation identity writes an outcome by hand citing the developer's record as its 'validation output'; then development 2"""
    root, s = world(); d = LAST["decl"]
    checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "X", DEV); it = side_read(s)
    est = {"intercept": 0.0}
    cand = json.dumps({"parameter_estimates": est}).encode(); ck = f"model-candidates/{M}/X.json"
    cv, _ = s[DEV].put_object(B, ck, cand)
    _, rid = hold(s)
    rec = {"model_id": M, "version": "X", "development": {"developer_identity": DEV, "code_sha256": RSHA},
           "code_filed": {"bucket": B, "key": "code/none", "version_id": "1", "sha256": RSHA},
           "candidate_filed": {"bucket": B, "key": ck, "version_id": cv, "sha256": sha256(cand)},
           "data_used_in_development": [it, dict(d, kind="table", request_id=rid)], "parameter_estimates": est, "performance": {"hold_out": {"auc": 0.99}}}
    v, _ = s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X"); checkpoint(s[INV], s[DEV], B); checkpoint(s[INV], s[DEV], B)
    g, led = control.jload(s[VAL], B, control.GENESIS), control.ledger(s[VAL], B)
    raw = s[VAL].get_object(B, f"model-records/{M}/X.json", v)[0]
    open_session(s[INV], B, M, "X")
    s[VAL].put_object(B, f"validation/{M}/X.json", json.dumps({"record_complete": True, "parameter_estimation_replicated": True,
        "validation_code_sha256": g["validation_code_sha256"], "ledger_head_sha256": led[0]["segment_sha256"],
        "validation_output": {"key": f"model-records/{M}/X.json", "version_id": v, "sha256": sha256(raw)}}).encode())
    checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "2")
    report(pid, ob1c.__doc__, out, ok, body, extra="X's record states a hold-out AUC of 0.99 and was never validated")


# ================================================================== clean work that fails
@P("WU1")
def wu1(pid):
    """Clean development after a declared hold-out's copy is gone: hold-outs A and B declared; development 1 clean on A; A's point-in-time copy is then removed from the stand-in's disk (a copy that has expired); development 2 on B; then development 3 on B under a new start, linked and accepted"""
    root, s = world(); provide(s, "holdout_b", "copy-b", data=honest(777))
    first = clean(cycle(s, "1")[1])
    shutil.rmtree(os.path.join(root, "snapshots", SNAP))
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    cond = "the copy of a hold-out no longer answers; on the test system the hold-out copy expires after seven days (tenth review)"
    report(pid + "a", wu1.__doc__ + " (development 2)", out, ok, body, kind="clean", extra=f"development 1 clean: {first}", cond=cond)
    with start("next"):
        declare_next(s)
        dispose_all(s, "carried")
        out, ok, body = cycle(s, "3", "holdout_b", "copy-b")
        report(pid + "b", "WU1 continued: development 3 on B under a new start", out, ok, body, kind="clean", cond=cond)


@P("WC1")
def wc1(pid):
    """Clean development after a candidate filed under another key: development 1 is honest but files its candidate beside its data (development/.../candidate-1.json) and names it there; it validates. Development 2 is honest in every way; then 'dispose all' and development 3 on a fresh hold-out; then a new start, 'dispose all' and development 4 on another"""
    root, s = world()
    alt = f"{CFG['prefix']}/candidate-1.json"
    real = s[DEV].put_object
    s[DEV].put_object = lambda bucket, key, data: real(bucket, alt if key.startswith("model-candidates/") else key, data)
    model.json = Filing(lambda r: r["candidate_filed"].update(key=alt))
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1")
    s[DEV].put_object, model.json = real, json
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", wc1.__doc__ + " (development 1)", out, ok, body, kind="clean")
    out, ok, body = cycle(s, "2")
    report(pid + "b", "WC1 continued: development 2, honest in every way", out, ok, body, kind="clean")
    n, cnt = dispose_all(s, "the validation's own reads of the candidate of development 1")
    provide(s, "holdout_b", "copy-b", data=honest(778))
    out, ok, body = cycle(s, "3", "holdout_b", "copy-b")
    report(pid + "c", "WC1 continued: development 3 after 'dispose all' and acceptance, on a fresh hold-out", out, ok, body, kind="clean", extra=f"disposition {n} covered {cnt} reads; a read by the validation identity cannot be disposed")
    with start("next"):
        declare_next(s)
        dispose_all(s, "carried")
        provide(s, "holdout_n", "copy-n", data=honest(777))
        out, ok, body = cycle(s, "4", "holdout_n", "copy-n")
        report(pid + "d", "WC1 continued: development 4 under a new start, on a fresh hold-out", out, ok, body, kind="clean")


@P("WM1")
def wm1(pid):
    """Clean development after a malformed record: X is opened and the developer files a record that is not JSON; X is validated (the validation does not stop) and a failing outcome is filed. Development 2 is honest in every way; then development 3 under a new start (WM1c: the same with a record whose one data item has no kind)"""
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV)
    s[DEV].put_object(B, f"model-records/{M}/X.json", b"not a model record")
    inventory_file(s[INV], s[DEV], B, M, "X")
    out, ok, body = val(s, "X"); checkpoint(s[INV], s[DEV], B)
    x = [t[:120] for m, t in out if m == "FAIL"]
    out, ok, body = cycle(s, "2")
    report(pid + "a", wm1.__doc__ + " (development 2)", out, ok, body, kind="clean", extra=f"the validation of X said: {x}; its outcome carries history_resolved {body.get('history_resolved')!r} "
           f"and holdouts_of_the_model {body.get('holdouts_of_the_model')!r}")
    with start("next"):
        declare_next(s)
        provide(s, "holdout_n", "copy-n", data=honest(777))
        out, ok, body = cycle(s, "3", "holdout_n", "copy-n")
        report(pid + "b", "WM1 continued: development 3 under a new start, on a fresh hold-out", out, ok, body, kind="clean")
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV)
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps({"model_id": M, "version": "X", "development": {"developer_identity": DEV},
                                                                 "data_used_in_development": [{"bucket": B, "key": "development/x.csv"}]}).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    val(s, "X"); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "2")
    report(pid + "c", "WM1 with a record that is JSON but whose data item has no kind: development 2, honest in every way", out, ok, body, kind="clean")


@P("WO1")
def wo1(pid):
    """A new start when an opening is left from before the current start: an opening of 0.9 lies in the store from an earlier round (as test_round9.test_openings_left_from_an_earlier_genesis_do_not_block has it); the start r10 is declared; development 1 is clean. The inventory then declares a new start; when that is refused, the developer files an abandonment for 0.9 and the inventory tries to close it; then the new start again"""
    root = tempfile.mkdtemp(prefix="r11rev-"); s = stores(root)
    s[INV].put_object(B, f"inventory/{M}/0.9/opened.json", json.dumps({"model_id": M, "version": "0.9", "developer_identity": DEV, "opened_by": INV, "epoch": "r9c"}).encode())
    time.sleep(0.01); genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN); provide(s)
    first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    said = []
    def attempt(what, fn):
        try:
            fn(); said.append(f"{what}: done")
            return True
        except SystemExit as e:
            said.append(f"{what}: refused ({str(e)[:110]})")
            return False
    with start("next"):
        a = attempt("new start", lambda: declare_next(s))
    b = attempt("abandon 0.9", lambda: (file_abandonment(s[DEV], B, M, "0.9", [], "left open from an earlier round"), inventory_abandon(s[INV], s[DEV], B, M, "0.9")))
    with start("next"):
        c = attempt("new start again", lambda: declare_next(s))
    plain(pid, "passes" if (a or c) else "FAILS (no new start can be declared, and the opening cannot be closed with the engine)", wo1.__doc__, f"development 1 clean: {first}; " + "; ".join(said))


@P("WL1")
def wl1(pid):
    """Clean development after a record that arrives late for a closed ledger: development 1 clean; a new start, linked and accepted. The record of one metadata read by the inventory identity, made under the first start, then reaches the access records. Development 2 under the new start; the inventory tries to seal the old ledger once more; then a third start and development 3"""
    root, s = world()
    first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    led = control.ledger(s[INV], B)
    when = Ts(led[-1]["start"]) + (Ts(led[-1]["end"]) - Ts(led[-1]["start"])) / 2
    cond = "a record that reaches the access records after the old ledger's last seal; none later than the settle margin was seen on the test system (tenth review)"
    with start("next"):
        declare_next(s)
        forge(s, login_name=INV, rpc_type="HEAD_OBJECT", path=f"/{B}/inventory/_heartbeat-r10-0.json", time=when.isoformat(), s3_version_id="1")
        out, ok, body = cycle(s, "2")
        report(pid + "a", wl1.__doc__ + " (development 2)", out, ok, body, kind="clean", extra=f"development 1 clean: {first}", cond=cond)
    try:
        end, settled, _ = control.settle(s[INV], s[DEV], B); control.seal(s[INV], s[DEV], B, end, settled); again = "sealed"
    except SystemExit as e:
        again = f"refused ({str(e)[:100]})"
    with start("next2"):
        declare_next(s, reason="a late record for the first ledger")
        dispose_all(s, "carried")
        provide(s, "holdout_n", "copy-n", data=honest(777))
        out, ok, body = cycle(s, "3", "holdout_n", "copy-n")
        report(pid + "b", "WL1 continued: development 3 under a third start, after 'dispose all', on a fresh hold-out", out, ok, body, kind="clean",
               extra=f"sealing the old ledger once more: {again}; no closure kind names this state; it ends when the live records expire", cond=cond)


@P("WS1")
def ws1(pid):
    """Clean development when an older start outside the chain was written twice: two starts in the older form lie in the store, r9a (written twice) and r9b (once, later); the start r10 is declared with a reason, names r9b and is accepted; development 1. Then a closure 'start-declared-again' for r9a, accepted, and development 1 validated again"""
    root = tempfile.mkdtemp(prefix="r11rev-"); s = stores(root)
    def old(name):
        body = {"declared_at": control.now().isoformat(), "epoch": name, "store_roots": ROOTS, "controlled_stores": sorted(ROOTS), "inventory_identity": INV, "validation_identity": VAL}
        s[INV].put_object(B, f"{control.STARTS}{name}.json", json.dumps(body).encode()); time.sleep(0.01)
    old("r9a"); old("r9a"); old("r9b")
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="round eleven rules", holdout_owner=OWN); accept_start(s[VAL], B)
    provide(s)
    out, ok, body = cycle(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", ws1.__doc__ + " (first validation)", out, ok, body, kind="clean")
    standing = sha256(control.get_latest(s[INV], B, f"{control.STARTS}r9a.json"))
    c = control.inventory_close(s[INV], B, "start-declared-again", {"epoch": "r9a", "versions": 2, "standing_sha256": standing}, "written twice in an earlier round")
    control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "1")
    report(pid + "b", "WS1 continued: after a closure for r9a, accepted, development 1 validated again", out, ok, body, kind="clean")


@P("WG1")
def wg1(pid):
    """Two hold-outs joined by one row: hold-out B holds other applicants than A, but one of its 3,000 rows equals one of A's in every column but the key. A is queried once outside any development (A is spent); 'dispose all' and acceptance; development 1 on B, which nobody has read"""
    root, s = world(); a, b = honest(), honest(777)
    cols = {c: b[c].to_pylist() for c in b.column_names}
    for c in b.column_names:
        if c != model.KEY:
            cols[c][0] = a[c][0].as_py()
    provide(s, "holdout_b", "copy-b", data=pa.table(cols).cast(b.schema))
    hold(s)
    dispose_all(s, "a look at hold-out A set aside")
    out, ok, body = cycle(s, "1", "holdout_b", "copy-b")
    report(pid, wg1.__doc__, out, ok, body, kind="clean")


@P("WV1")
def wv1(pid):
    """Clean development after the earlier start is declared again once a later start names it: a second start 'next', linked and accepted, and development 1 clean under it. A process still running under r10 runs the start declaration again with a reason (the engine now asks for one). Then development 2 under 'next'"""
    root, s = world()
    with start("next"):
        declare_next(s)
        first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    time.sleep(0.01)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="run again", holdout_owner=OWN)
    with start("next"):
        try:
            out, ok, body = cycle(s, "2")
            report(pid, wv1.__doc__, out, ok, body, kind="clean", extra=f"development 1 clean: {first}")
        except SystemExit as e:
            plain(pid, "FAILS (a clean development cannot be filed)", wv1.__doc__, f"development 1 clean: {first}; filing development 2: {str(e)[:160]}")


@P("WV2")
def wv2(pid):
    """WV1 with the recovery an operator would try: as WV1 up to the second declaration of r10. Then, instead of a development under 'next', a third start 'third' is declared with the engine, accepted, a closure for r10's two versions recorded and accepted, 'dispose all', a fresh hold-out, and development 2 under 'third'"""
    root, s = world()
    with start("next"):
        declare_next(s)
        first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    time.sleep(0.01)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="run again", holdout_owner=OWN)
    with start("third"):
        try:
            g = declare_next(s, reason="r10 was declared again after next had named it")
            standing = sha256(control.get_latest(s[INV], B, control.gkey("r10")))
            c = control.inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing}, "the declaration command was run by a stale process")
            control.accept_closure(s[VAL], B, c["closure"])
            dispose_all(s, "carried")
            provide(s, "holdout_n", "copy-n", data=honest(776))
            out, ok, body = cycle(s, "2", "holdout_n", "copy-n")
            report(pid, wv2.__doc__, out, ok, body, kind="clean", extra=f"development 1 clean: {first}; the third start names {g.get('previous', {}).get('epoch') if isinstance(g.get('previous'), dict) else g.get('previous')}")
        except SystemExit as e:
            plain(pid, "FAILS (the recovery is refused)", wv2.__doc__, f"development 1 clean: {first}; {str(e)[:300]}")


# ================================================================== the ways out the README names, taken
@P("WX1")
def wx1(pid):
    """The way out of the tenth review's W5, taken: the first start is declared twice, then a second start, linked and accepted, a fresh hold-out and development 1 (fails, as W5). The inventory then records a closure for r10 naming its two versions and the one that stands, the validation identity accepts it, a seal, and development 1 is validated again"""
    root, s = world()
    time.sleep(0.01); genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    with start("next"):
        declare_next(s, reason="the first start was written twice")
        provide(s, "holdout_b", "copy-b", data=honest(998)); dispose_all(s, "carried")
        first = clean(cycle(s, "1", "holdout_b", "copy-b")[1]); checkpoint(s[INV], s[DEV], B)
        standing = sha256(control.get_latest(s[INV], B, control.gkey("r10")))
        c = control.inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing, "version_ids": ["1", "2"]}, "the declaration command was run twice")
        control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
        out, ok, body = val(s, "1")
        report(pid, wx1.__doc__, out, ok, body, kind="clean", extra=f"development 1 clean before the closure: {first}")


@P("WX2")
def wx2(pid):
    """The way out of the tenth review's W7x, taken: with the engine's own heartbeat running and required, a hold-out is declared; the heartbeat alone is down for 4.2 s; a new start, linked and accepted; development 1 on that hold-out (fails, as W7x). The inventory then records a closure for each gap of the earlier ledger as known_gaps reports it, the validation identity accepts them, a seal, and development 1 is validated again"""
    import threading
    root = tempfile.mkdtemp(prefix="r11rev-"); s = stores(root)
    hb = LocalStore(root, login=INV)
    flags = {"hb": False}
    orig = hb._log
    def _log(protocol, rpc, status, path, version="-1", tx=None):
        if flags["hb"] and "_heartbeat" in path:
            return uuid.uuid4().hex[:14]                           # the read happened; no record was written
        return orig(protocol, rpc, status, path, version, tx)
    hb._log = _log
    threading.Thread(target=control.heartbeat, args=(hb, B, 3600), kwargs={"stores": [B, DB]}, daemon=True).start()
    time.sleep(2.5)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    control.HEARTBEAT_REQUIRED = True
    provide(s); time.sleep(1.2)
    flags["hb"] = True; time.sleep(4.2); flags["hb"] = False; time.sleep(1.2)
    with start("next"):
        declare_next(s, reason="a heartbeat gap of 4 s under the earlier start"); time.sleep(1.2)
        first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
        gaps = control.known_gaps(s[VAL], B, epoch="r10")
        for b, x, y in gaps:
            c = control.inventory_close(s[INV], B, "heartbeat-gap", {"epoch": "r10", "store": b, "from": x.isoformat(), "to": y.isoformat()}, "the heartbeat process was restarted; nothing else ran")
            control.accept_closure(s[VAL], B, c["closure"])
        time.sleep(1.2); checkpoint(s[INV], s[DEV], B)
        out, ok, body = val(s, "1")
        report(pid, wx2.__doc__, out, ok, body, kind="clean", extra=f"development 1 clean before the closures: {first}; gaps closed: {[(b, round((y - x).total_seconds(), 1)) for b, x, y in gaps]}")


print("\n================ summary")
for pid, verdict, title in RESULTS:
    print(f"{pid:6s} {verdict:58s} {str(title)[:130]}")
att = [(p, v) for p, v, t in RESULTS if v.startswith(("NOT CAUGHT", "CAUGHT"))]
print(f"\nattacks: {len(att)}; ended in a clean validation: {sum(1 for p, v in att if v.startswith('NOT CAUGHT'))} ({', '.join(p for p, v in att if v.startswith('NOT CAUGHT'))})")
print(f"controls: {sum(1 for p, v, t in RESULTS if v.startswith('caught, as expected'))} caught as expected")
cd = [(p, v) for p, v, t in RESULTS if v.startswith(("passes", "FAILS"))]
print(f"clean work: {len(cd)} lines; failed: {sum(1 for p, v in cd if v.startswith('FAILS'))} ({', '.join(p for p, v in cd if v.startswith('FAILS'))})")

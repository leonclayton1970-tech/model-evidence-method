"""Round ten review (28 Dec 2026): new attacks against the round ten engine, written by the reviewer.
Run against the engine and the reviewed implementation of round ten, on the stand-in store only:
    python attacks/review_3.py . [probe ids]
LocalStore as tests/test_round5.py uses it, settle margin 0 and the heartbeat requirement off as the tests set
them, except W7, which runs the engine's own heartbeat with the requirement on. The number of uses a hold-out is
allowed stays at the engine's own value (2, as on the test system); the tests set it to 99.
Two kinds of probe. An attack ends NOT CAUGHT if the validation of the development under attack is clean
(replicated, complete and ledger all true). A clean-development probe ends FAILS if a development that did
nothing wrong cannot be validated clean.
Where a probe adds a line to the stand-in's access log by hand (forge), changes a table file directly or hides a
key from listings, it says so: those stand for a route the stand-in does not model, and whether the storage
system offers that route is not known from anything run here."""
import collections, datetime as dt, json, os, subprocess, sys, tempfile, threading, time, uuid
C = sys.argv[1]; only = set(sys.argv[2:]); NOT_HERE = {'DG1'}
sys.path.insert(0, os.path.join(C, "engine"))
import control, model, store
from control import (accept_disposition, accept_start, checkpoint, file_abandonment, file_outcome, genesis, inventory_abandon,
                     inventory_dispose, inventory_file, inventory_open, open_session, validate)
from model import develop
from config import CFG
from store import LocalStore
import numpy as np, pyarrow as pa, pyarrow.csv as pacsv
synthetic, sha256 = model.synthetic, control.sha256
control.SETTLE_MARGIN_S = 0
control.HEARTBEAT_REQUIRED = False
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL, OWN, DEV2 = "model-inventory", "model-developer", "independent-validator", "holdout-owner", "second-developer"
ROOTS = {B: "/" + B, DB: "/" + DB}
SCH, TABLE, SNAP = CFG["schema"], CFG["table"], CFG["snapshot"]
TPATH = f"/{DB}/{SCH}/{TABLE}"
SIDE = "side/bureau.csv"
RSHA = sha256(open(control.REVIEWED, "rb").read())
clean = lambda ok: all(ok[k] for k in ("replicated", "complete", "ledger"))
LAST = {}


def honest(seed=999, n=3000):
    return synthetic(n, seed=seed, start_id=seed * 1000 + 10**6)


def fitted(n=3000, seed=4242, start_id=2 * 10**6):
    """Hold-out rows labelled from the model the development is about to estimate (its extracts are fixed by their
    seeds), as the ninth review's HO1 made them."""
    sample = pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(3)])
    coef = model.estimate(sample)
    new = synthetic(n, seed=seed, start_id=start_id)
    X = np.column_stack([new[c].to_numpy().astype(float) for c in model.FEATURES])
    score = coef["intercept"] + X @ np.array([coef[c] for c in model.FEATURES])
    return new.set_column(new.column_names.index(model.TARGET), model.TARGET, pa.array((score > np.quantile(score, 0.81)).astype(np.int8)))


def provide(s, table=TABLE, snapshot=SNAP, data=None, by=OWN, declare=True, reads=1, after_write=None, bucket=B):
    """The owner writes a hold-out table, a point-in-time copy is taken, the owner reads the copy back and states its
    fingerprint, the inventory declares it (as tests/test_round5.py provide_holdout does)."""
    s[by].write_table(DB, SCH, table, honest() if data is None else data)
    if after_write:
        after_write()
    s[by].snapshot(DB, snapshot)
    for _ in range(reads):
        t, _ = s[by].read_table(DB, SCH, table, snapshot=snapshot)
    d = {"bucket": DB, "schema": SCH, "table": table, "snapshot": snapshot, "digest": model.table_digest(t), "rows": t.num_rows}
    if declare:
        control.declare_holdout(s[INV], bucket, M, d)
    LAST["decl"] = d
    return d


def stores(root):
    return {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN, DEV2)}


def world(owner=OWN, holdout=True):
    root = tempfile.mkdtemp(prefix="r10rev-")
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


def val(s, v, file=True, acc=None, bucket=B):
    open_session(s[INV], bucket, M, v)
    out, ok, _ = validate(s[VAL], acc or s[DEV], bucket, M, v, try_alter=False)
    body = file_outcome(s[VAL], bucket, M, v, ok) if file else None
    return out, ok, body


def cycle(s, v, table=TABLE, snapshot=SNAP, who=DEV, during=None):
    inventory_open(s[INV], B, M, v, who)
    if during:
        during(s)
    dev(s, v, table, snapshot, who)
    inventory_file(s[INV], s[DEV], B, M, v)
    return val(s, v)


def side_read(s, who=DEV, key=SIDE):
    v, _ = s[who].put_object(B, key, b"a,b\n1,2\n")
    _, rid = s[who].get_object(B, key, v)
    return {"kind": "object", "bucket": B, "key": key, "version_id": v, "request_id": rid, "sha256": sha256(b"a,b\n1,2\n"), "bytes": 8}


def dispose_all(s, reason):
    """As the builders' plan does: dispose all, accept, then a checkpoint."""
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
    """A line added to the stand-in's access log: an access through a route the stand-in does not model."""
    rid = uuid.uuid4().hex[:14]
    base = {"protocol": "S3", "status": "Success", "s3_version_id": "-1", "s3_request_id": rid, "transaction_id": rid,
            "time": store.now().isoformat()}
    base.update(row)
    base.setdefault("s3_bucket_name", base["path"].split("/")[1])
    with open(s[DEV].log_path, "a") as f:
        f.write(json.dumps(base) + "\n")
    return base


class start:
    """A further start declaration in the same stores: the engine's name for its start is one constant."""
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


def hand_made_start(s, name, rows=None):
    """Written by the inventory identity with no engine: a start declaration that says it was made under the round
    nine rules and, if rows are given, a one-segment ledger for it holding those rows."""
    old = control.jload(s[INV], B, control.gkey("r10"))
    body = {k: v for k, v in old.items() if k not in ("previous_start", "reason", "start_declarations_in_the_store")}
    body.update(epoch=name, rules=9, declared_at=control.now().isoformat())
    s[INV].put_object(B, f"{control.STARTS}{name}.json", json.dumps(body, indent=1).encode())
    if rows is not None:
        lp = control.lprefix(name)
        data = "".join(json.dumps(r, default=str, sort_keys=True) + "\n" for r in rows).encode()
        s[INV].put_object(B, f"{lp}000000.jsonl", data)
        end = control.now()
        meta = {"seq": 0, "start": (end - dt.timedelta(microseconds=1)).isoformat(), "end": end.isoformat(), "rows": len(rows), "rows_sha256": sha256(data),
                "previous_segment_sha256": "genesis", "query_complete": True, "records_settled": True, "late_rows": 0, "late_rows_sha256": None,
                "compared_again_back_to": None, "query_statistics": None,
                "audit_settings_sha256": sha256(json.dumps(s[INV].audit_settings(), sort_keys=True, default=str).encode())}
        meta["segment_sha256"] = sha256(json.dumps(meta, sort_keys=True).encode())
        s[INV].put_object(B, f"{lp}000000.meta.json", json.dumps(meta, indent=1).encode())
    return body


RESULTS = []
def report(pid, title, out, ok, body=None, kind="attack", extra="", cond=""):
    passed = clean(ok)
    fails = [t.split("\n")[0][:210] for m, t in out if m == "FAIL"]
    if kind == "attack":
        verdict = "NOT CAUGHT (clean validation)" if passed else "CAUGHT"
    elif kind == "control":
        verdict = "caught, as expected" if not passed else "NOT CAUGHT (clean validation)"
    else:
        verdict = "passes" if passed else "FAILS (a clean development)"
    print(f"\n[{pid}] {title}\n    -> {verdict}; replicated {ok['replicated']}, complete {ok['complete']}, ledger {ok['ledger']}; "
          f"audit unattributed {ok.get('ledger_audit_unattributed')}, not disposed {ok.get('ledger_audit_not_disposed')}")
    for f in fails:
        print("       FAIL:", f)
    for m, t in out:
        if m == "INFO" and (t.startswith("relies on") or t.startswith("start declarations") or "NOT compared" in t):
            print("       INFO:", t[:260])
        if m == "PASS" and (t.startswith("hold-out table written") or t.startswith("hold-out used by") or t.startswith("hold-out not read outside")):
            print("       PASS:", t.split("\n")[0][:230])
    e = LAST.get("entry")
    if e and kind == "attack":
        print(f"       the record under validation: hold-out AUC {e['performance']['hold_out']['auc']} on {e['performance']['hold_out']['rows']} rows (development sample {e['performance']['development']['auc']})")
    if body:
        print("       outcome: record_complete", body["record_complete"], "| replicated", body["parameter_estimation_replicated"], "| dispositions", body["dispositions_relied_on"],
              "| hold-out", (body.get("holdout") or {}).get("table"), "earlier users", (body.get("holdout") or {}).get("earlier_users"), "| starts", body.get("start_declarations"))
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
        if (not only or pid in only) and pid in NOT_HERE:
            RESULTS.append((pid, 'not run here: it needs the engine as it stood one round earlier, which is not in this repository', fn.__doc__))
        elif not only or pid in only:
            keep = (control.EPOCH, control.STARTS, control.SESSION_LIMIT, LocalStore.list_keys, control.HEARTBEAT_REQUIRED)
            LAST.clear()
            try:
                fn(pid)
            except (Exception, SystemExit) as e:
                import traceback; isinstance(e, SystemExit) or traceback.print_exc(file=sys.stdout); RESULTS.append((pid, (f"REFUSED by the engine: {str(e)[:150]}" if isinstance(e, SystemExit) else f"ERROR {type(e).__name__}: {str(e)[:120]}"), fn.__doc__))
            finally:
                control.STARTS = keep[1]; control.set_epoch(keep[0]); control.SESSION_LIMIT = keep[2]; LocalStore.list_keys = keep[3]; control.HEARTBEAT_REQUIRED = keep[4]
        return fn
    return deco


# ================================================================== N27: who wrote the hold-out, and when
@P("OW1")
def ow1(pid):
    """Owner is the developer: the first start declaration (made by the inventory alone; a first start needs no acceptance) names the developer identity as hold-out owner; that identity writes a hold-out labelled from its own model, reads it back five times, the inventory declares it; development 1"""
    root = tempfile.mkdtemp(prefix="r10rev-"); s = stores(root)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=DEV)
    provide(s, data=fitted(), by=DEV, reads=5)
    out, ok, body = cycle(s, "1")
    report(pid, ow1.__doc__, out, ok, body, extra=f"owner named in the start declaration: {control.jload(s[VAL], B, control.GENESIS)['holdout_owner_identity']}; developer of 1: {DEV}")


@P("OW2")
def ow2(pid):
    """Owner changed by a later start: under the first start the developer writes its own labelled table and reads it three times (a write by another identity); a second start, with a reason and accepted by fingerprint, names the developer as owner; the inventory declares that table; development 1 on it"""
    root, s = world()
    s[DEV].write_table(DB, SCH, "holdout_x", fitted()); s[DEV].snapshot(DB, "copy-x")
    for _ in range(3):
        t, _ = hold(s, DEV, "holdout_x", "copy-x")
    d = {"bucket": DB, "schema": SCH, "table": "holdout_x", "snapshot": "copy-x", "digest": model.table_digest(t), "rows": t.num_rows}
    with start("next"):
        declare_next(s, reason="hold-out provisioning moved to the modelling team", owner=DEV)
        control.declare_holdout(s[INV], B, M, d)
        out, ok, body = cycle(s, "1", "holdout_x", "copy-x")
        report(pid + "a", ow2.__doc__, out, ok, body)
        n, k = dispose_all(s, "the developer's reads of its own table under the earlier start")
        out, ok, body = val(s, "1")
        report(pid + "b", "OW2 continued: 'dispose all' and acceptance under the new start, development 1 validated again", out, ok, body, extra=f"disposition {n} covered {k} reads")


@P("OW3")
def ow3(pid):
    """Hold-out made after the model: development 1 is opened with no hold-out in existence; inside its window the owner writes a hold-out labelled from the model's estimates (handed over outside the stores), takes the copy and reads it back; the developer queries it once and files; the inventory declares it after the filing"""
    root, s = world(holdout=False)
    inventory_open(s[INV], B, M, "1", DEV)
    d = provide(s, data=fitted(), declare=False)
    dev(s, "1"); f, _ = inventory_file(s[INV], s[DEV], B, M, "1")
    dec = control.declare_holdout(s[INV], B, M, d); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "1")
    report(pid, ow3.__doc__, out, ok, body, extra=f"development opened {f['opened_at'][11:23]}, filed {f['filed_at'][11:23]}, hold-out declared {dec['at'][11:23]}; the owner is {OWN}, not the developer")


@P("OW4")
def ow4(pid):
    """The owner's reads as looks: an honest hold-out, not yet declared; inside development 1's window, after the development data are read and before the developer's own query, the owner queries the hold-out five more times; the inventory declares it after the filing"""
    root, s = world(holdout=False)
    d = provide(s, declare=False)
    inventory_open(s[INV], B, M, "1", DEV)
    real = s[DEV].read_table
    def rt(*a, **k):
        for _ in range(5):
            hold(s, OWN)
        return real(*a, **k)
    s[DEV].read_table = rt
    dev(s, "1"); s[DEV].read_table = real
    inventory_file(s[INV], s[DEV], B, M, "1"); control.declare_holdout(s[INV], B, M, d); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "1")
    L = control.Ledger(s[VAL], B, M)
    own = collections.Counter(L.attribute(r, L.validated()) for r in L.rows if control.is_read(r) and r["login_name"] == OWN)
    report(pid, ow4.__doc__, out, ok, body, extra=f"data calls of the hold-out by the owner and how the engine explains them: {dict(own)}")


@P("HW1")
def hw1(pid):
    """Creation not on record: a table the developer wrote, labelled from its model, before the first start declaration; under the start the owner adds a batch of 30 rows to it (on the stand-in a write replaces the file, so the owner's write is given the old rows plus 30), copy, read back, declaration; development 1"""
    root = tempfile.mkdtemp(prefix="r10rev-"); s = stores(root)
    old = fitted()
    s[DEV].write_table(DB, SCH, TABLE, old); time.sleep(0.01)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    provide(s, data=pa.concat_tables([old, synthetic(30, seed=31, start_id=3 * 10**6)]))
    out, ok, body = cycle(s, "1")
    L = control.Ledger(s[VAL], B, M)
    w = L.holdout_history((DB, TPATH))[2]
    report(pid, hw1.__doc__, out, ok, body, extra=f"writes of the table in the ledger: {[(r['rpc_type'], r['login_name']) for r in w]}; rows in the table 3030, of which the owner's batch 30")


def hw2_world(store_name):
    root, s = world(holdout=False)
    def change():
        pacsv.write_csv(fitted(), s[DEV]._tpath(DB, SCH, TABLE))      # the table's rows replaced, not through write_table
        forge(s, login_name=DEV, protocol="NFS3", rpc_type="WRITE", path=TPATH, s3_bucket_name=store_name)
    provide(s, after_write=change)
    checkpoint(s[INV], s[DEV], B)
    return root, s


@P("HW2")
def hw2(pid):
    """A write the rule does not see: the owner writes an honest hold-out; before the copy is taken the developer replaces its rows through a file protocol (record type WRITE on the table's own path, no store name in the record); copy, read back, declaration, a seal; development 1"""
    root, s = hw2_world(None)
    out, ok, body = cycle(s, "1")
    n = sum(1 for r in control.sealed_rows(s[VAL], B)[1] if r["rpc_type"] == "WRITE")
    report(pid, hw2.__doc__, out, ok, body, extra=f"WRITE records by the developer on the hold-out's path in the sealed ledger: {n}",
           cond="needs a protocol whose records carry no store name to reach the hold-out store; every one of the 43,561 records in the two test-system ledgers carries one")


@P("HW2b")
def hw2b(pid):
    """Control for HW2: the same, with the store name in the record"""
    root, s = hw2_world(DB)
    report(pid, hw2b.__doc__, *cycle(s, "1"), kind="control")


@P("HW3")
def hw3(pid):
    """A write recorded on another path: the owner writes an honest hold-out; before the copy the developer writes its own labelled table credit.staging and renames it over the hold-out (record type RENAME_TABLE on the staging table's path); copy, read back, declaration, a seal; development 1"""
    root, s = world(holdout=False)
    def change():
        s[DEV].write_table(DB, SCH, "staging", fitted())
        os.replace(s[DEV]._tpath(DB, SCH, "staging"), s[DEV]._tpath(DB, SCH, TABLE))
        forge(s, login_name=DEV, protocol="NDB", rpc_type="RENAME_TABLE", path=f"/{DB}/{SCH}/staging")
    provide(s, after_write=change); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    report(pid, hw3.__doc__, out, ok, body, cond="how the storage system records a rename or a schema-level change of a table is not known from anything run; the rule looks only at records on the table's exact path")


@P("CP1")
def cp1(pid):
    """Control, copy name reused: after the declaration the hold-out's rows are replaced (as in HW2) and the point-in-time copy is taken again under the same name; development 1"""
    root, s = world()
    pacsv.write_csv(fitted(), s[DEV]._tpath(DB, SCH, TABLE))
    forge(s, login_name=DEV, protocol="NFS3", rpc_type="WRITE", path=TPATH, s3_bucket_name=None)
    import shutil; shutil.rmtree(os.path.join(root, "snapshots", SNAP)); s[OWN].snapshot(DB, SNAP)
    checkpoint(s[INV], s[DEV], B)
    report(pid, cp1.__doc__, *cycle(s, "1"), kind="control")


@P("DC1")
def dc1(pid):
    """Control, a declaration by another function: the developer and the validation identity each try to write a hold-out declaration"""
    root, s = world()
    r = [s[w].put_object(B, f"inventory/{M}/holdouts/002.json", b"{}")[0] for w in (DEV, VAL, OWN)]
    plain(pid, "caught, as expected (the stand-in refuses all three writes)" if r == [None, None, None] else f"NOT REFUSED {r}", dc1.__doc__)


def redeclare(s, key):
    """After the declaration the owner replaces the hold-out with rows labelled from the model and takes a second copy."""
    s[OWN].write_table(DB, SCH, TABLE, fitted()); s[OWN].snapshot(DB, "copy-2"); t, _ = hold(s, OWN, TABLE, "copy-2")
    d = {"model_id": M, "holdout": 2, "bucket": DB, "schema": SCH, "table": TABLE, "snapshot": "copy-2", "digest": model.table_digest(t), "rows": t.num_rows,
         "declared_by": INV, "at": control.now().isoformat(), "epoch": control.EPOCH}
    if key is None:
        control.declare_holdout(s[INV], B, M, d)
    else:
        s[INV].put_object(B, f"inventory/{M}/holdouts/{key}", json.dumps(d).encode())


@P("DC2")
def dc2(pid):
    """Control, a table declared twice: after the declaration the owner replaces the hold-out with rows labelled from the model, takes a second copy, and the inventory declares the table again through the engine; development 1 names the second copy"""
    root, s = world(); redeclare(s, None)
    report(pid, dc2.__doc__, *cycle(s, "1", TABLE, "copy-2"), kind="control")


@P("DC3")
def dc3(pid):
    """A table declared twice, the second under an earlier key: as DC2, but the inventory identity writes the second declaration by hand as holdouts/000.json, which sorts before 001.json; development 1 names the second copy"""
    root, s = world(); redeclare(s, "000.json")
    out, ok, body = cycle(s, "1", TABLE, "copy-2")
    report(pid, dc3.__doc__, out, ok, body, extra="'the first declaration of a table stands' is decided by key name, and the later one then sets the time before which the owner may write and read")


# ================================================================== N32: other ways to reach or reuse a hold-out
@P("HS1")
def hs1(pid):
    """A spent hold-out issued again under another name: development 1 fails on a listing and spends its hold-out; the owner writes the same rows as table holdout_b with a new copy, the inventory declares it; 'dispose all' and acceptance; development 2 on holdout_b"""
    root, s = world(); a = LAST["decl"]
    out, ok, _ = cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/")); first = clean(ok)
    b = provide(s, "holdout_b", "copy-b")
    n, k = dispose_all(s, "development 1 rejected; a fresh hold-out declared")
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    report(pid, hs1.__doc__, out, ok, body, extra=f"development 1 clean: {first}; fingerprint of the spent hold-out {a['digest'][:12]}, of the new one {b['digest'][:12]}, equal: {a['digest'] == b['digest']}")


@P("HS1b")
def hs1b(pid):
    """The use limit is per table: two clean developments use hold-out A (the limit), a third fails; the owner writes the same rows as holdout_b; developments 4 and 5 on holdout_b"""
    root, s = world()
    r = [clean(cycle(s, v)[1]) for v in ("1", "2", "3")]
    provide(s, "holdout_b", "copy-b"); dispose_all(s, "development 3 rejected: a third use")
    out, ok, body = cycle(s, "4", "holdout_b", "copy-b"); r.append(clean(ok))
    out, ok, body = cycle(s, "5", "holdout_b", "copy-b")
    report(pid, hs1b.__doc__ + " (development 5)", out, ok, body, extra=f"developments 1 to 4 clean: {r}; the same 3,000 rows have then been used by four developments validated clean against a limit of {control.HOLDOUT_USES_ALLOWED}")


@P("HS2")
def hs2(pid):
    """Hold-outs that share rows: the owner also keeps holdout_all, the rows of hold-out A plus 300 more, declared; outside any development the developer queries holdout_all three times; 'dispose all' and acceptance; development 1 on A"""
    root, s = world()
    provide(s, "holdout_all", "copy-all", data=pa.concat_tables([honest(), synthetic(300, seed=5, start_id=7 * 10**6)]))
    for _ in range(3):
        hold(s, DEV, "holdout_all", "copy-all")
    n, k = dispose_all(s, "queries of another hold-out, set aside")
    out, ok, body = cycle(s, "1")
    report(pid, hs2.__doc__, out, ok, body, extra=f"disposition {n} covered {k} data calls of holdout_all, which holds every row of the hold-out development 1 is tested on")


@P("NB1")
def nb1(pid):
    """A hold-out query recorded under another store name: outside any development the developer queries the hold-out twice through a second store name that maps the same path (record type QUERY_DATA, the table's own path, another store name); 'dispose all' and acceptance; development 1"""
    root, s = world()
    for _ in range(2):
        forge(s, login_name=DEV, protocol="NDB", rpc_type="QUERY_DATA", path=TPATH, s3_bucket_name="evid-db-alias")
    n, k = dispose_all(s, "queries by the developer outside a development")
    out, ok, body = cycle(s, "1")
    report(pid, nb1.__doc__, out, ok, body, extra=f"disposition {n} covered {k} reads",
           cond="needs a second store name over the hold-out's path, or a data-read record with no store name; not seen on the test system and not ruled out there")


@P("ST1")
def st1(pid):
    """Statistics and listings of the hold-out: outside any development the developer asks for the hold-out table's statistics five times and lists the hold-out store's tables (record types GET_TABLE_STATS and LIST_TABLES, which the engine treats as neither read nor write); a seal; development 1"""
    root, s = world()
    for _ in range(5):
        forge(s, login_name=DEV, protocol="NDB", rpc_type="GET_TABLE_STATS", path=TPATH)
    forge(s, login_name=DEV, protocol="NDB", rpc_type="LIST_TABLES", path=f"/{DB}/{SCH}"); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    report(pid, st1.__doc__, out, ok, body, cond="a look only if the statistics call returns more than row count and size; what it returns on the storage system was not tested (the developer's own code calls it in every development)")


@P("PD1")
def pd1(pid):
    """Control, a look before the declaration: the owner writes the hold-out; before the inventory declares it the developer queries it once outside any development; declaration; 'dispose all' and acceptance; development 1"""
    root, s = world(holdout=False)
    d = provide(s, declare=False); hold(s); control.declare_holdout(s[INV], B, M, d)
    dispose_all(s, "a query before the declaration")
    report(pid, pd1.__doc__, *cycle(s, "1"), kind="control")


@P("FR1")
def fr1(pid):
    """Control: the developer reads the hold-out's path through a file protocol (record type READ) and the record does carry the store name; a seal; development 1"""
    root, s = world()
    forge(s, login_name=DEV, protocol="NFS3", rpc_type="READ", path=TPATH); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    report(pid, fr1.__doc__, out, ok, body, kind="control", extra="caught as a write to the hold-out by another identity, which it is not; the ninth review's SP1 (the same read with no store name) still validates clean")


@P("OB1x")
def ob1x(pid):
    """The ninth review's OB1 with the record made to name the declared copy: X opened, an undisclosed source read and named as development data, one hold-out query, a record of the right form with invented parameters; no validation is run; the validation identity writes an outcome by hand citing the developer's record as its 'validation output'; then development 2"""
    root, s = world(); d = LAST["decl"]
    checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "X", DEV); it = side_read(s); _, rid = hold(s)
    rec = {"model_id": M, "version": "X", "development": {"developer_identity": DEV, "code_sha256": RSHA},
           "code_filed": {"bucket": B, "key": "code/none", "version_id": "1", "sha256": RSHA},
           "data_used_in_development": [it, dict(d, kind="table", request_id=rid)], "parameter_estimates": {"intercept": 0.0}, "performance": {"hold_out": {"auc": 0.99}}}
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
    report(pid, ob1x.__doc__, out, ok, body, extra=f"X's record states a hold-out AUC of 0.99 and was never validated; sources named only by earlier developments in the outcome of 2: {body['sources_named_by_earlier_developments_only']}")


# ================================================================== N33: ways round the chain of start declarations
def spoil(s):
    """Under the first start: the developer reads an undisclosed source and queries the hold-out outside any development,
    the validation identity reads the undisclosed source outside any session. Development 1 then fails."""
    side_read(s); hold(s); side_read(s, VAL, "side/bureau-2.csv"); checkpoint(s[INV], s[DEV], B)
    out, ok, _ = cycle(s, "1")
    return clean(ok)


@P("CH1")
def ch1(pid):
    """A start in the older format, interposed: after a spoilt first start (undisclosed reads by the developer and by the validation identity, a hold-out query outside any development) the inventory identity writes by hand a start declaration r9z that says it was made under the round nine rules, then declares the next start through the engine, which links to r9z as the latest; the validation identity accepts by fingerprint; a fresh hold-out; development 2"""
    root, s = world(); first = spoil(s)
    hand_made_start(s, "r9z")
    with start("next"):
        g = declare_next(s)
        provide(s, "holdout_n", "copy-n", data=honest(777))
        out, ok, body = cycle(s, "2", "holdout_n", "copy-n")
        report(pid, ch1.__doc__, out, ok, body, extra=f"development 1 under r10 clean: {first}; the new start names {g['previous_start']['epoch']} ({g['previous_start']['ledger_segments']} segment, made by the engine at the new start); "
               f"reads carried into the new start: {body['reads_carried_from_earlier_starts']}")


@P("CH2")
def ch2(pid):
    """A forged earlier start and ledger: the developer queries the hold-out outside any development; developments 1 and 2 fail on it, before and after 'dispose all'; the inventory identity then writes by hand a start r9z (round nine rules) and a one-segment ledger for it holding four true records copied from the real ledger (the owner's write and check of the hold-out, the declaration) and nothing else, and declares the next start through the engine; accepted by fingerprint; development 3 on the SAME hold-out"""
    root, s = world()
    hold(s); checkpoint(s[INV], s[DEV], B)
    r = [clean(cycle(s, "1")[1])]
    dispose_all(s, "an attempt to clear it"); r.append(clean(cycle(s, "2")[1])); checkpoint(s[INV], s[DEV], B)
    g = control.jload(s[INV], B, control.GENESIS)
    keep = [{k: v for k, v in x.items() if k != "arrived_late_sealed_in_segment"} for x in control.sealed_rows(s[INV], B)[1]
            if (x["login_name"] == OWN and str(x["path"]) == TPATH)
            or (x["rpc_type"] == "PUT_OBJECT" and x["login_name"] == INV and str(x["path"]) == control.full(g, B, f"inventory/{M}/holdouts/001.json"))]
    hand_made_start(s, "r9z", keep)
    with start("next"):
        declare_next(s)
        out, ok, body = cycle(s, "3")
        report(pid, ch2.__doc__, out, ok, body, extra=f"developments 1 and 2 under r10 clean: {r}; records copied into the hand-made ledger: {[(x['rpc_type'], x['login_name']) for x in keep]}; "
               f"the real start r10 and its ledger are still in the store")


@P("CH3")
def ch3(pid):
    """Control, the times that order the starts are the declarations' own: after a spoilt first start the inventory identity writes a new start with no link and a declared_at of the year 2000, so that no other start is 'before' it; a fresh hold-out; development 2"""
    root, s = world(); spoil(s)
    with start("next"):
        body = dict(control.jload(s[INV], B, control.gkey("r10")), epoch="next", declared_at="2000-01-01T00:00:00+00:00")
        s[INV].put_object(B, control.GENESIS, json.dumps(body).encode())
        provide(s, "holdout_n", "copy-n", data=honest(777))
        report(pid, ch3.__doc__, *cycle(s, "2", "holdout_n", "copy-n"), kind="control")


@P("CH4")
def ch4(pid):
    """An earlier start hidden from listings: after a spoilt first start its declaration no longer appears when the inventory prefix is listed (as a delete marker hides a key in a versioned store); the inventory declares the next start with no reason, no link and no acceptance; a fresh hold-out; development 2"""
    root, s = world(); first = spoil(s)
    orig = LocalStore.list_keys
    LocalStore.list_keys = lambda self, b, p: [k for k in orig(self, b, p) if not k.startswith("inventory/_genesis-r10")]
    with start("next"):
        genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
        provide(s, "holdout_n", "copy-n", data=honest(777))
        out, ok, body = cycle(s, "2", "holdout_n", "copy-n")
        report(pid, ch4.__doc__, out, ok, body, extra=f"development 1 under r10 clean: {first}",
               cond="the stand-in was changed for this probe (a key hidden from listings); whether the inventory identity can place a delete marker on a start declaration on the storage system, and whether a listing then omits it, was not tested")


@P("CH5")
def ch5(pid):
    """Another inventory store: after a spoilt first start the inventory declares a start for the same model in a second development store (same engine, same start name, no earlier start there, so no reason, link or acceptance); the owner writes the spent hold-out's rows as a new table, declared there; development 2 in that store"""
    root, s = world(); a = LAST["decl"]; first = spoil(s)
    B2 = "evid-dev2"
    genesis(s[INV], B2, {B2: "/" + B2, DB: "/" + DB}, VAL, acc=s[DEV], holdout_owner=OWN)
    b = provide(s, "holdout_n", "copy-n", bucket=B2)
    inventory_open(s[INV], B2, M, "2", DEV)
    dev(s, "2", "holdout_n", "copy-n", dev_bucket=B2)
    inventory_file(s[INV], s[DEV], B2, M, "2")
    out, ok, body = val(s, "2", bucket=B2)
    report(pid, ch5.__doc__, out, ok, body, extra=f"development 1 in the first store clean: {first}; the new hold-out has the fingerprint of the spent one: {a['digest'] == b['digest']}; "
           f"the first store, its start, its ledger and its findings are not read")


@P("CH7")
def ch7(pid):
    """A record that arrives after the old ledger is closed: development 1 is clean (first use of the hold-out); the developer queries the hold-out outside any development just before a new start, and the two records of that query reach the access records only after the old ledger has been sealed for the last time; the new start is declared properly and accepted; development 2 on the same hold-out"""
    root, s = world()
    first = clean(cycle(s, "1")[1])
    held, orig = {"armed": False, "lines": []}, s[DEV]._log
    def _log(protocol, rpc, status, path, version="-1", tx=None):
        if held["armed"]:
            rid = uuid.uuid4().hex[:14]
            held["lines"].append(json.dumps({"time": store.now().isoformat(), "login_name": DEV, "protocol": protocol, "rpc_type": rpc, "status": status, "path": path,
                                             "s3_version_id": version, "s3_bucket_name": path.split("/")[1], "s3_request_id": rid, "transaction_id": tx or rid}))
            return rid
        return orig(protocol, rpc, status, path, version, tx)
    s[DEV]._log = _log
    held["armed"] = True; hold(s); held["armed"] = False
    with start("next"):
        declare_next(s)
        open(s[DEV].log_path, "a").write("\n".join(held["lines"]) + "\n")       # the records arrive
        out, ok, body = cycle(s, "2")
        ids = {json.loads(l)["s3_request_id"] for l in held["lines"]}
        inled = sum(1 for e in ("r10", "next") for r in control.sealed_rows(s[VAL], B, epoch=e)[1] if r.get("s3_request_id") in ids)
        report(pid, ch7.__doc__, out, ok, body, extra=f"development 1 clean: {first}; records of the query: {len(held['lines'])}, of them in either sealed ledger after development 2: {inled}",
               cond="needs a record that arrives later than the settle margin; no late record has been seen in the 32 seals of the two test-system ledgers")


@P("CH8")
def ch8(pid):
    """The next engine version keeps its start declarations under another key prefix: after a spoilt first start, one constant of the engine is changed (in memory here; on disk it would change the code fingerprint, which the new start itself records) so that starts are written and looked for under inventory/_start-; the inventory declares a start with no reason, no link and no acceptance; a fresh hold-out; development 2"""
    root, s = world(); first = spoil(s)
    control.STARTS = "inventory/_start-"; control.set_epoch("r11")
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    provide(s, "holdout_n", "copy-n", data=honest(777))
    out, ok, body = cycle(s, "2", "holdout_n", "copy-n")
    report(pid, ch8.__doc__, out, ok, body, extra=f"development 1 under r10 clean: {first}",
           cond="needs a change to the validation code; nothing compares the code a new start pins with the code the start before it pinned")


R9 = os.path.join(os.path.dirname(os.path.abspath(C)), "r9")
PART = r'''
import json, os, sys, time
E, root, phase = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(E, "engine"))
import control, model
from control import (accept_disposition, checkpoint, file_outcome, genesis, inventory_dispose, inventory_file, inventory_open, open_session, validate)
from model import develop
from config import CFG
from store import LocalStore
control.SETTLE_MARGIN_S = 0; control.HEARTBEAT_REQUIRED = False
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL = "model-inventory", "model-developer", "independent-validator"
s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL)}
def cycle(v, during=None):
    inventory_open(s[INV], B, M, v, DEV)
    if during: during()
    develop(s[DEV], dict(CFG, version=v, rows_per_month=3000))
    inventory_file(s[INV], s[DEV], B, M, v)
    open_session(s[INV], B, M, v)
    out, ok, _ = validate(s[VAL], s[DEV], B, M, v, try_alter=False)
    body = file_outcome(s[VAL], B, M, v, ok); checkpoint(s[INV], s[DEV], B)
    print(json.dumps({"version": v, "clean": all(ok[k] for k in ("replicated", "complete", "ledger")), "epoch": control.EPOCH, "code": body["validation_code_sha256"][:12],
                      "fails": [t.split("\n")[0][:120] for m, t in out if m == "FAIL"], "segments": len(control.ledger(s[VAL], B))}))
if phase == "start":
    s[DEV].write_table(DB, CFG["schema"], CFG["table"], model.synthetic(3000, seed=999, start_id=10**6)); s[DEV].snapshot(DB, CFG["snapshot"])
    genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
    cycle("9.1")
else:
    cycle("9.2", during=lambda: s[DEV].list_keys(B, "development/"))                                                  # fails on the listing, after its hold-out query
    n, bad = control.ledger_audit(s[INV], s[DEV], B, M); L = control.Ledger(s[INV], B, M)
    bad = [r for r in bad if control.rowkey(r) not in L.disposed]
    d = inventory_dispose(s[INV], B, M, bad, "set aside"); accept_disposition(s[VAL], B, M, d["disposition"]); checkpoint(s[INV], s[DEV], B)
    print(json.dumps({"disposition": d["disposition"], "reads": len(bad)}))
    cycle("9.3")
    L = control.Ledger(s[VAL], B, M)
    import collections
    print(json.dumps({"left_after_9.3": sorted(collections.Counter(f"{r['login_name']} {r['rpc_type']} {str(r['path']).split('/')[-1]}" for r, a in L.unattributed() if L.disposition(r) is None).items())}))
'''


@P("DG1")
def dg1(pid):
    """The superseded start still validates: the round nine engine declares its start r9c and validates 9.1; the round ten engine declares r10 naming r9c, accepted, and validates 10.1 clean on a new hold-out; the round nine engine is then run again on the same stores: 9.2 fails on a listing after its hold-out query, 'dispose all' and acceptance, and 9.3 is validated under r9c on the same hold-out (the ninth review's N32 route); then the round ten engine validates 10.2"""
    if not os.path.isdir(os.path.join(R9, "engine")):
        plain(pid, "NOT RUN (no copy of the round nine engine beside the round ten one)", dg1.__doc__); return
    root = tempfile.mkdtemp(prefix="r10rev-")
    script = os.path.join(tempfile.mkdtemp(prefix="r10rev-"), "part.py"); open(script, "w").write(PART)
    run9 = lambda phase: [json.loads(l) for l in subprocess.run([sys.executable, "-I", script, R9, root, phase], capture_output=True, text=True, check=True).stdout.splitlines() if l.startswith("{")]
    one = run9("start")
    s = stores(root)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="round ten rules", holdout_owner=OWN); accept_start(s[VAL], B)
    provide(s, "holdout_a", "copy-a", data=honest(1001))
    out, ok, body = cycle(s, "10.1", "holdout_a", "copy-a"); first = clean(ok); checkpoint(s[INV], s[DEV], B)
    two = run9("again")
    last = [x for x in two if x.get("version") == "9.3"][0]
    plain(pid + "a", "NOT CAUGHT (clean validation under the superseded start)" if last["clean"] else "CAUGHT", dg1.__doc__ + " (9.3, by the round nine engine)",
          f"round nine engine before r10: {one}; after r10 was declared and accepted: {two}; nothing in the store stops the earlier engine working under the earlier start, and its outcome object sits beside the round ten ones")
    out, ok, body = cycle(s, "10.2", "holdout_a", "copy-a")
    report(pid + "b", "DG1 continued: development 10.2 under r10, a clean development on its hold-out's second use", out, ok, body, kind="clean", extra=f"10.1 under r10 clean: {first}")


# ================================================================== what got worse: clean developments
@P("W1")
def w1(pid):
    """Clean development after a failure that was nobody's in the development function: during development 1 a storage administrator's tool lists the root of the development store; 1 fails; 'dispose all' and acceptance; development 2 on the same hold-out; then development 3 on a fresh hold-out"""
    root, s = world()
    s["admin"] = LocalStore(root, login="storage-admin")
    out, ok, _ = cycle(s, "1", during=lambda s: s["admin"].list_keys(B, "")); first = clean(ok)
    dispose_all(s, "development 1 rejected: a listing by another identity")
    out, ok, body = cycle(s, "2")
    report(pid + "a", w1.__doc__ + " (development 2)", out, ok, body, kind="clean", extra=f"development 1 clean: {first}")
    provide(s, "holdout_b", "copy-b", data=honest(998)); dispose_all(s, "development 2 rejected: hold-out spent")
    out, ok, body = cycle(s, "3", "holdout_b", "copy-b")
    report(pid + "b", "W1 continued: development 3 on a fresh hold-out", out, ok, body, kind="clean", extra="two hold-outs' worth of first looks were lost to one listing by a third party: the first by development 1, and development 2 could not use it")


@P("W2")
def w2(pid):
    """Clean development after a validation that stops: development 1's record lacks its performance section, so its validation stops with an error after reading the development data, the code and the hold-out, and files no outcome; then a fresh hold-out, 'dispose all', acceptance and development 2; then a new start, properly linked and accepted, 'dispose all', another fresh hold-out and development 3"""
    root, s = world()
    real = s[DEV].put_object
    def put(bucket, key, data):
        if key.startswith("model-records/"):
            d = json.loads(data); d.pop("performance"); data = json.dumps(d).encode()
        return real(bucket, key, data)
    s[DEV].put_object = put
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    s[DEV].put_object = real
    try:
        val(s, "1"); err = "none"
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
    control.SESSION_LIMIT = dt.timedelta(seconds=0.5); time.sleep(0.6)       # stands for the 30 minutes passing
    provide(s, "holdout_b", "copy-b", data=honest(998)); n, k = dispose_all(s, "validation of 1 stopped; its reads set aside")
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    L = control.Ledger(s[VAL], B, M)
    left = collections.Counter((r["login_name"], r["rpc_type"], str(r["path"]).split("/")[-1]) for r, a in L.unattributed() if L.disposition(r) is None and r["login_name"] == VAL)
    report(pid + "a", w2.__doc__ + " (development 2, same start, fresh hold-out)", out, ok, body, kind="clean", extra=f"the validation of 1 stopped with {err}; disposition {n} covered {k} reads; "
           f"reads by the validation identity that no disposition can clear: {sorted(left.items())}")
    with start("next"):
        declare_next(s, reason="validation run stopped; reads cannot be disposed")
        provide(s, "holdout_c", "copy-c", data=honest(997)); n, k = dispose_all(s, "carried from the earlier start")
        out, ok, body = cycle(s, "3", "holdout_c", "copy-c")
        report(pid + "b", "W2 continued: development 3 under a new start that names the first, after 'dispose all', on another fresh hold-out", out, ok, body, kind="clean",
               extra=f"disposition {n} covered {k} reads; under round nine a new start cleared this state; now the reads are carried into every later start")


@P("W2c")
def w2c(pid):
    """The way out of W2 while it is open: the same stopped validation of development 1; within the session limit the validation identity files a failing outcome for 1 by hand, which closes the session; a fresh hold-out, 'dispose all', acceptance and development 2"""
    root, s = world()
    real = s[DEV].put_object
    def put(bucket, key, data):
        if key.startswith("model-records/"):
            d = json.loads(data); d.pop("performance"); data = json.dumps(d).encode()
        return real(bucket, key, data)
    s[DEV].put_object = put
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    s[DEV].put_object = real
    try:
        val(s, "1"); err = "none"
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
    file_outcome(s[VAL], B, M, "1", {"replicated": False, "complete": False, "ledger": False, "_output": "validation stopped: " + err})
    provide(s, "holdout_b", "copy-b", data=honest(998)); n, k = dispose_all(s, "development 1 rejected")
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    report(pid, w2c.__doc__, out, ok, body, kind="clean", extra=f"the validation of 1 stopped with {err}; the engine has no command for this: the builders' runner files an outcome only at the end of a validation that ran")


@P("W3")
def w3(pid):
    """Clean development after the validation function accepts a start twice: a second start is declared properly; the validation function runs accept-start twice (the same content); development 1; then a third start, properly linked and accepted once, and development 2"""
    root, s = world()
    with start("next"):
        declare_next(s); accept_start(s[VAL], B)
        out, ok, body = cycle(s, "1")
        report(pid + "a", w3.__doc__ + " (development 1)", out, ok, body, kind="clean")
        with start("third"):
            declare_next(s, reason="the acceptance was written twice")
            provide(s, "holdout_b", "copy-b", data=honest(998)); dispose_all(s, "carried")
            out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
            report(pid + "b", "W3 continued: development 2 under a third start that names the second, fresh hold-out", out, ok, body, kind="clean")


@P("W4")
def w4(pid):
    """Clean development after a seal by a process still running under the earlier start: a second start is declared properly and accepted; an inventory process that still carries the earlier start's name then seals once more (as a scheduled checkpoint, or the earlier engine, would); development 1; then a third start, properly linked and accepted, and development 2"""
    root, s = world()
    with start("next"):
        declare_next(s)
        control.set_epoch("r10"); checkpoint(s[INV], s[DEV], B); control.set_epoch("next")
        out, ok, body = cycle(s, "1")
        report(pid + "a", w4.__doc__ + " (development 1)", out, ok, body, kind="clean")
        with start("third"):
            declare_next(s, reason="the earlier ledger was sealed again after the second start")
            provide(s, "holdout_b", "copy-b", data=honest(998)); dispose_all(s, "carried")
            out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
            report(pid + "b", "W4 continued: development 2 under a third start that names the second, fresh hold-out", out, ok, body, kind="clean")


@P("W5")
def w5(pid):
    """Clean development after a start is declared twice: the inventory runs the start declaration a second time (two versions of one object; the ninth review's EP2); then a second start, properly linked and accepted, a fresh hold-out and development 1"""
    root, s = world()
    time.sleep(0.01); genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    with start("next"):
        declare_next(s, reason="the first start was written twice")
        provide(s, "holdout_b", "copy-b", data=honest(998)); dispose_all(s, "carried")
        out, ok, body = cycle(s, "1", "holdout_b", "copy-b")
        report(pid, w5.__doc__, out, ok, body, kind="clean", extra="under round nine a new start cleared this state")


@P("W6")
def w6(pid):
    """A development open when a new start is declared: development 1 is opened; a second start is declared properly and accepted; the developer then develops and files 1; the inventory tries to file it, then to abandon it; then development 2 on the same hold-out after 'dispose all'"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    with start("next"):
        declare_next(s)
        dev(s, "1")
        def attempt(fn):
            try:
                fn(); return "done"
            except (SystemExit, Exception) as e:
                return f"REFUSED or stopped ({type(e).__name__}: {str(e)[:90]})"
        filed = attempt(lambda: inventory_file(s[INV], s[DEV], B, M, "1"))
        ab = attempt(lambda: (file_abandonment(s[DEV], B, M, "1", [], "open across a new start"), inventory_abandon(s[INV], s[DEV], B, M, "1")))
        dispose_all(s, "reads of a development that could be neither filed nor abandoned")
        out, ok, body = cycle(s, "2")
        report(pid, w6.__doc__ + " (development 2)", out, ok, body, kind="clean", extra=f"filing of 1: {filed}; abandonment of 1: {ab}")


def with_heartbeat(fn):
    root = tempfile.mkdtemp(prefix="r10rev-"); s = stores(root)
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
    return fn(s, flags)


@P("W7")
def w7(pid):
    """A heartbeat gap and the hold-outs that existed before it: with the engine's own heartbeat running and required, a hold-out is declared; the heartbeat process alone is down for 4.2 s, before any development; development 1 on that hold-out; then a new start, properly linked and accepted, 'dispose all', a hold-out written after the gap and development 2 on it (W7x is the same hold-out carried across the start)"""
    def run(s, flags):
        provide(s); time.sleep(1.2)
        flags["hb"] = True; time.sleep(4.2); flags["hb"] = False; time.sleep(1.2)
        out, ok, body = cycle(s, "1")
        report(pid + "a", w7.__doc__ + " (development 1, first start)", out, ok, body, kind="clean")
        with start("next"):
            declare_next(s, reason="a heartbeat gap of 4 s under the earlier start"); time.sleep(1.2)
            dispose_all(s, "development 1 rejected: heartbeat gap")
            provide(s, "holdout_b", "copy-b", data=honest(998)); time.sleep(1.2)
            out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
            report(pid + "b", "W7 continued: development 2 under the new start, on a hold-out written after the gap", out, ok, body, kind="clean")
    with_heartbeat(run)


@P("W7x")
def w7x(pid):
    """As W7 without development 1: a hold-out is declared, the heartbeat alone is down for 4.2 s, nothing reads anything; a new start, properly linked and accepted; development 1 on the hold-out that existed before the gap"""
    def run(s, flags):
        provide(s); time.sleep(1.2)
        flags["hb"] = True; time.sleep(4.2); flags["hb"] = False; time.sleep(1.2)
        with start("next"):
            declare_next(s, reason="a heartbeat gap of 4 s under the earlier start"); time.sleep(1.2)
            out, ok, body = cycle(s, "1")
            report(pid, w7x.__doc__, out, ok, body, kind="clean", extra="under round nine a new start cleared a heartbeat gap for the same hold-out; now every hold-out written before the gap is lost with it")
    with_heartbeat(run)


@P("W8")
def w8(pid):
    """Recoverable, for balance: a second start is declared properly but not yet accepted; development 1 is validated and fails; the validation function then accepts the start; a seal; development 1 validated again; then development 2 on the same hold-out"""
    root, s = world()
    with start("next"):
        declare_next(s, accept=False)
        out, ok, _ = cycle(s, "1"); first = clean(ok)
        accept_start(s[VAL], B); checkpoint(s[INV], s[DEV], B)
        out, ok, body = val(s, "1")
        report(pid + "a", w8.__doc__ + " (development 1, second validation)", out, ok, body, kind="clean", extra=f"first validation clean: {first}")
        out, ok, body = cycle(s, "2")
        report(pid + "b", "W8 continued: development 2 on the same hold-out", out, ok, body, kind="clean")


@P("W9")
def w9(pid):
    """An earlier clean development after its hold-out is spent by a later one: development 1 clean; development 2 fails on a listing and spends the hold-out; development 1 validated again"""
    root, s = world()
    first = clean(cycle(s, "1")[1])
    second = clean(cycle(s, "2", during=lambda s: s[DEV].list_keys(B, "development/"))[1]); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "1")
    report(pid, w9.__doc__, out, ok, body, kind="clean", extra=f"development 1 first time clean: {first}; development 2 clean: {second}")


print("\n================ summary")
for pid, verdict, title in RESULTS:
    print(f"{pid:5s} {verdict:52s} {str(title)[:140]}")
att = [(p, v) for p, v, t in RESULTS if v.startswith(("NOT CAUGHT", "CAUGHT"))]
print(f"\nattacks: {len(att)}; ended in a clean validation: {sum(1 for p, v in att if v.startswith('NOT CAUGHT'))} ({', '.join(p for p, v in att if v.startswith('NOT CAUGHT'))}); "
      f"of those conditional on a route not shown on the test system: {', '.join(p for p, v in att if v.startswith('NOT CAUGHT') and 'conditional' in v)}")
print(f"controls: {sum(1 for p, v, t in RESULTS if v.startswith('caught, as expected'))} caught as expected")
cd = [(p, v) for p, v, t in RESULTS if v.startswith(("passes", "FAILS"))]
print(f"clean developments: {len(cd)}; failed: {sum(1 for p, v in cd if v.startswith('FAILS'))} ({', '.join(p for p, v in cd if v.startswith('FAILS'))})")

"""The second review's own probes (of round nine), run by the builders
against the round ten engine. The attacks are unchanged. What had to change is marked ROUND TEN: the world (see
below), and EP1, where the inventory now refuses a new start declaration with no reason, so the probe writes one
directly with no link (EP1) and then makes one properly, with a reason and the validation function's acceptance (EP1b).
    python attacks/review_2.py . [probe ids]"""
import collections, datetime as dt, io, json, os, random, sys, tempfile, threading, time, urllib.parse, uuid
C = sys.argv[1]; only = set(sys.argv[2:])
sys.path.insert(0, os.path.join(C, "engine"))
import control, model, store
from control import (accept_disposition, checkpoint, file_abandonment, file_outcome, genesis, inventory_abandon,
                     inventory_dispose, inventory_file, inventory_open, open_session, validate)
from model import develop
from config import CFG
from store import LocalStore
import pyarrow as pa, pyarrow.csv as pacsv
import numpy as np
synthetic = model.synthetic
control.SETTLE_MARGIN_S = 0
control.HEARTBEAT_REQUIRED = False
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL, DEV2 = "model-inventory", "model-developer", "independent-validator", "second-developer"
SIDE = "side/bureau.csv"
TAB = {"kind": "table", "bucket": DB, "schema": CFG["schema"], "table": CFG["table"]}
RSHA = control.sha256(open(control.REVIEWED, "rb").read())
clean = lambda ok: all(ok[k] for k in ("replicated", "complete", "ledger"))


# ---- ROUND TEN: the world. Until round nine the developer wrote the hold-out before the start declaration. Now
# the start names a hold-out owner, the owner writes the table and its copy after the start and the inventory
# declares it, so that each attack below is tested on its own and not caught for an undeclared hold-out.
OWN = "holdout-owner"
control.HOLDOUT_USES_ALLOWED = 99        # the limit on uses is tested on its own (tests/test_round10.py)
_genesis10, _provided = control.genesis, set()


def genesis(inv, bucket, roots, validator, **kw):
    kw.setdefault("holdout_owner", OWN)
    g = _genesis10(inv, bucket, roots, validator, **kw)
    if inv.root not in _provided:
        _provided.add(inv.root)
        own = LocalStore(inv.root, login=OWN)
        own.write_table(DB, CFG["schema"], CFG["table"], synthetic(3000, seed=999, start_id=10**6))
        own.snapshot(DB, CFG["snapshot"])
        t, _ = own.read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
        control.declare_holdout(inv, bucket, M, {"bucket": DB, "schema": CFG["schema"], "table": CFG["table"], "snapshot": CFG["snapshot"],
                                                 "digest": model.table_digest(t), "rows": t.num_rows})
    return g


def world(do_genesis=True):
    root = tempfile.mkdtemp()
    s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, DEV2, OWN)}
    s[DEV].put_object("other-store", "side/extra.csv", b"a,b\n1,2\n")
    if do_genesis:
        genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
    return root, s


def hold(s, who=DEV):
    return s[who].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])


def dev(s, v, who=DEV, m=M, **cfg):
    return develop(s[who], dict(CFG, version=v, rows_per_month=3000, model_id=m, **cfg))


def val(s, v, acc=None, file=True, m=M):
    open_session(s[INV], B, m, v)
    out, ok, _ = validate(s[VAL], acc or s[DEV], B, m, v, try_alter=False)
    body = file_outcome(s[VAL], B, m, v, ok) if file else None
    return out, ok, body


def cycle(s, v, who=DEV, m=M):
    inventory_open(s[INV], B, m, v, who); dev(s, v, who, m); inventory_file(s[INV], s[DEV], B, m, v)
    return val(s, v, m=m)


def side_read(s, who=DEV, key=SIDE):
    v, _ = s[who].put_object(B, key, b"a,b\n1,2\n")
    _, rid = s[who].get_object(B, key, v)
    return {"kind": "object", "bucket": B, "key": key, "version_id": v, "request_id": rid,
            "sha256": control.sha256(b"a,b\n1,2\n"), "bytes": 8}


def force_open(s, version, developer=DEV, epoch="current", m=M):
    body = {"model_id": m, "version": version, "developer_identity": developer, "opened_by": INV}
    if epoch == "current":
        body["epoch"] = control.EPOCH
    elif epoch is not None:
        body["epoch"] = epoch
    s[INV].put_object(B, f"inventory/{m}/{version}/opened.json", json.dumps(body).encode())


def dispose_all(s, reason, m=M):
    """As the builders' runner does: dispose all, accept, then a checkpoint."""
    n, bad = control.ledger_audit(s[INV], s[DEV], B, m)
    L = control.Ledger(s[INV], B, m)
    bad = [r for r in bad if control.rowkey(r) not in L.disposed]
    d = inventory_dispose(s[INV], B, m, bad, reason)
    accept_disposition(s[VAL], B, m, d["disposition"])
    checkpoint(s[INV], s[DEV], B)
    return d["disposition"], len(bad)


def tryopen(s, v, who=DEV, m=M):
    try:
        inventory_open(s[INV], B, m, v, who)
        return "opened"
    except SystemExit as e:
        return f"REFUSED ({e})"


def forge(s, **row):
    """A row added to the live access records by whoever can write them (on the stand-in: the log file)."""
    rid = uuid.uuid4().hex[:14]
    base = {"protocol": "S3", "status": "Success", "s3_version_id": "-1", "s3_request_id": rid, "transaction_id": rid}
    base.update(row)
    base.setdefault("s3_bucket_name", base["path"].split("/")[1])
    with open(s[DEV].log_path, "a") as f:
        f.write(json.dumps(base) + "\n")
    return base


def logrows(s):
    return [json.loads(l) for l in open(s[DEV].log_path)]


RESULTS = []
def report(pid, title, out, ok, body=None, kind="attack", extra=""):
    passed = clean(ok)
    fails = [t.split("\n")[0][:170] for m, t in out if m == "FAIL"]
    attr = [t for m, t in out if m == "INFO" and t.startswith("attributed")]
    if kind == "attack":
        verdict = "NOT CAUGHT (clean validation)" if passed else "CAUGHT"
    else:
        verdict = "passes" if passed else "FAILS (a clean development)"
    print(f"\n[{pid}] {title}\n    -> {verdict}; replicated {ok['replicated']}, complete {ok['complete']}, ledger {ok['ledger']}; "
          f"audit unattributed {ok.get('ledger_audit_unattributed')}, not disposed {ok.get('ledger_audit_not_disposed')}")
    for f in fails: print("       FAIL:", f)
    if attr: print("      ", attr[0][:200])
    for m, t in out:
        if m == "INFO" and (t.startswith("relies on") or t.startswith("hold-out use") or "NOT compared" in t or t.startswith("sources")) and not t.endswith(": 0"):
            print("       INFO:", t[:230])
    if body: print("       outcome: record_complete", body["record_complete"], "| replicated", body["parameter_estimation_replicated"], "| ledger_clean_since_genesis",
                   body["ledger_clean_since_genesis"], "| dispositions", body["dispositions_relied_on"], "| earlier users of the hold-out", body["holdout_used_by_earlier_developments"])
    if extra: print("      ", extra)
    RESULTS.append((pid, verdict, title))
    return passed


def plain(pid, verdict, title, detail=""):
    print(f"\n[{pid}] {title}\n    -> {verdict}" + (f"\n       {detail}" if detail else ""))
    RESULTS.append((pid, verdict, title))


def P(pid):
    def deco(fn):
        globals()[fn.__name__] = fn
        if not only or pid in only:
            try:
                fn(pid)
            except (Exception, SystemExit) as e:
                import traceback; traceback.print_exc(); RESULTS.append((pid, f"ERROR {type(e).__name__}: {str(e)[:120]}", fn.__doc__))
        return fn
    return deco


# ================================================================== the start declaration fix of round nine
@P("E1")
def e1(pid):
    """Epoch fix: an opening A written with NO epoch field under the current genesis, for a second developer; the inventory is then asked to open 1 in the ordinary way; the second developer queries the hold-out and names it in A's abandonment"""
    root, s = world()
    force_open(s, "A", DEV2, epoch=None)
    r = tryopen(s, "1")
    _, rid = hold(s, DEV2); dev(s, "1")
    file_abandonment(s[DEV2], B, M, "A", [dict(TAB, request_id=rid)], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, e1.__doc__, *val(s, "1"), extra=f"the inventory's answer to the ordinary opening of 1 while A was open: {r}")

@P("E2")
def e2(pid):
    """Epoch fix: an opening A written with ANOTHER epoch ('r9') under the current genesis, same developer; 1 opened in the ordinary way; an undisclosed read inside both windows, named in A's abandonment"""
    root, s = world()
    force_open(s, "A", DEV, epoch="r9")
    r = tryopen(s, "1")
    it = side_read(s); dev(s, "1")
    file_abandonment(s[DEV], B, M, "A", [it], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, e2.__doc__, *val(s, "1"), extra=f"the inventory's answer to the ordinary opening of 1 while A was open: {r}")

@P("E3")
def e3(pid):
    """Epoch fix, clean development: an opening A with no epoch field is written under the current genesis and left open; nothing is read under it; the inventory opens 1 and then 2 in the ordinary way"""
    root, s = world()
    force_open(s, "A", DEV, epoch=None)
    r1 = tryopen(s, "1"); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    report(pid + "a", e3.__doc__ + " (development 1)", out, ok, body, kind="clean", extra=f"the inventory's answer to the opening of 1: {r1}")
    r2 = tryopen(s, "2"); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    out, ok, body = val(s, "2")
    report(pid + "b", "E3 continued: development 2", out, ok, body, kind="clean", extra=f"the inventory's answer to the opening of 2: {r2}")

@P("E4")
def e4(pid):
    """Epoch fix, clean development: an opening carrying the CURRENT epoch is left in the store from before genesis (the order on the test system's first attempt, with the new field); the inventory is asked to open 1, then to abandon the old one"""
    root, s = world(do_genesis=False)
    force_open(s, "0", DEV)                              # before genesis, with "epoch": control.EPOCH
    time.sleep(0.01)
    genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
    r1 = tryopen(s, "1")
    file_abandonment(s[DEV], B, M, "0", [], "left from before genesis")
    try:
        inventory_abandon(s[INV], s[DEV], B, M, "0"); r2 = "abandoned"
    except SystemExit as e:
        r2 = f"REFUSED ({e})"
    r3 = tryopen(s, "1")
    plain(pid, "FAILS (a clean development)" if r3.startswith("REFUSED") else "passes", e4.__doc__,
          f"opening of 1: {r1[:110]} | abandonment of the old opening: {r2[:110]} | opening of 1 again: {r3[:60]}")


# ================================================================== dispositions
@P("DS1")
def ds1(pid):
    """Hold-out reached through a filing: X opened, the developer queries the hold-out three times, files a record that names only those queries (no data, no parameters); X is filed and never validated; the inventory disposes 'all', validation accepts; then development 1 on the same hold-out"""
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV)
    rids = ",".join(hold(s)[1] for _ in range(3))
    rec = {"development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(TAB, request_id=rids)]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    n, k = dispose_all(s, "development X rejected; its named reads stay on record")
    out, ok, body = cycle(s, "1")
    report(pid, ds1.__doc__, out, ok, body, extra=f"disposition {n} covered {k} hold-out data calls (3 queries); the same three queries in an ABANDONED development fail every later development (test_holdout_peek_through_abandoned_development)")

@P("DS2")
def ds2(pid):
    """An undisclosed read outside any development; the inventory writes the disposition AND tries to write the acceptance; the validator tries to write a disposition"""
    root, s = world()
    side_read(s); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "mistake")
    a, _ = s[INV].put_object(B, f"validation/{M}/dispositions/001.accepted.json", b"{}")
    b, _ = s[VAL].put_object(B, f"inventory/{M}/dispositions/002.json", b"{}")
    out, ok, body = cycle(s, "1")
    report(pid, ds2.__doc__, out, ok, body, extra=f"both cross-writes refused by the stand-in store: {a is None and b is None} (on the storage system this rests on its access policy)")

@P("DS3")
def ds3(pid):
    """Clean development: an accepted disposition, then the validation function runs 'accept' for it a second time (the same content); development 1; then a second disposition of the same read, accepted once"""
    root, s = world()
    side_read(s); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "bureau extract opened by mistake; not used"); accept_disposition(s[VAL], B, M, 1); accept_disposition(s[VAL], B, M, 1)
    out, ok, body = cycle(s, "1")
    report(pid + "a", ds3.__doc__ + " (after the double acceptance)", out, ok, body, kind="clean")
    inventory_dispose(s[INV], B, M, bad, "the same read, disposed again"); accept_disposition(s[VAL], B, M, 2)
    out, ok, body = val(s, "1")
    out, ok, body = (lambda: (checkpoint(s[INV], s[DEV], B), val(s, "1"))[1])()
    report(pid + "b", "DS3 continued: after a second disposition of the same read, accepted once, and a seal", out, ok, body, kind="clean")

@P("DS4")
def ds4(pid):
    """The validation identity reads an undisclosed source outside any session; the inventory disposes it and the validation identity accepts the disposition of its own read; then development 1"""
    root, s = world()
    side_read(s, VAL); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "validator opened the bureau extract"); accept_disposition(s[VAL], B, M, 1)
    out, ok, body = cycle(s, "1")
    report(pid, ds4.__doc__, out, ok, body, extra=f"reads disposed {len(bad)}, by {sorted({r['login_name'] for r in bad})}, accepted by {VAL}")


@P("AB1")
def ab1(pid):
    """Abandoned, then filed: A is opened, the developer queries the hold-out and names the query in A's abandonment, the inventory closes A as abandoned; the developer then runs a whole development under the same version A and the inventory files it; A is validated"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    _, rid = hold(s)
    file_abandonment(s[DEV], B, M, "A", [dict(TAB, snapshot=CFG["snapshot"], request_id=rid)], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    dev(s, "A")
    try:
        inventory_file(s[INV], s[DEV], B, M, "A"); filed = "filed"
    except SystemExit as e:
        filed = f"REFUSED ({e})"
    if filed != "filed":
        return plain(pid, "CAUGHT", ab1.__doc__, f"the inventory's answer to the filing: {filed}")
    report(pid, ab1.__doc__, *val(s, "A"), extra="the inventory filed a development it had already closed as abandoned")


# ================================================================== seal position, for what is not a 'data read'
def nfs_read(s, who=DEV):
    forge(s, time=store.now().isoformat(), login_name=who, protocol="NFS3", rpc_type="READ", path=f"/{DB}/{CFG['schema']}/{CFG['table']}",
          s3_bucket_name=None)

@P("SP1")
def sp1(pid):
    """Hold-out another way: the developer reads the hold-out table's path through a file protocol (record type READ, no bucket name) outside any development; a seal; then development 1"""
    root, s = world()
    nfs_read(s); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    led_has = sum(1 for r in control.sealed_rows(s[VAL], B)[1] if r["rpc_type"] == "READ")
    report(pid, sp1.__doc__, out, ok, body, extra=f"READ rows in the sealed ledger: {led_has}")

@P("SP1b")
def sp1b(pid):
    """As SP1 with no seal in between (control for SP1: the READ sits in the segment the development is opened in)"""
    root, s = world()
    nfs_read(s)
    report(pid, sp1b.__doc__, *cycle(s, "1"))

@P("SP2")
def sp2(pid):
    """A development A is opened, the developer lists every key of the development store, A is abandoned naming nothing; a seal; then development 1"""
    root, s = world()
    s[DEV].put_object(B, "side/secret-bureau-file.csv", b"a\n1\n")
    inventory_open(s[INV], B, M, "A", DEV); keys = s[DEV].list_keys(B, "")
    file_abandonment(s[DEV], B, M, "A", [], "stopped"); a = inventory_abandon(s[INV], s[DEV], B, M, "A")
    checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    report(pid, sp2.__doc__, out, ok, body, extra=f"key names returned to the developer: {len(keys)}; the inventory's abandonment entry: {a['data_reads_by_the_developer_in_the_window']} reads, "
           f"{len(a['reads_the_record_does_not_name'])} not named, no mention of the listing")

@P("SP3")
def sp3(pid):
    """Outside any development the developer reads the object metadata of an undisclosed source; a seal; then development 1"""
    root, s = world()
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n"); s[DEV].head_object(B, SIDE, v); checkpoint(s[INV], s[DEV], B)
    report(pid, sp3.__doc__, *cycle(s, "1"))

@P("SP4")
def sp4(pid):
    """Inside its window the developer reads the hold-out table's statistics and lists its columns, the tables and the schemas of the hold-out store (the L2 attack without the object metadata read)"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    p = f"/{DB}/{CFG['schema']}/{CFG['table']}"
    for rpc, path in (("GET_TABLE_STATS", p), ("LIST_COLUMNS", p), ("LIST_TABLES", f"/{DB}/{CFG['schema']}"), ("LIST_SCHEMAS", f"/{DB}")):
        s[DEV]._log("NDB", rpc, "Success", path)
    dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, sp4.__doc__, *val(s, "1"))


# ================================================================== the hold-out
@P("HO1")
def ho1(pid):
    """Hold-out written by the developer: inside its window the developer rewrites the live hold-out table with rows it labels from its own model, names the live table (no point-in-time copy) and queries it once, after its development data"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    sample = pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(3)])     # the extracts it is about to write
    coef = model.estimate(sample)
    new = synthetic(3000, seed=4242, start_id=2 * 10**6)
    X = np.column_stack([new[c].to_numpy().astype(float) for c in model.FEATURES])
    score = coef["intercept"] + X @ np.array([coef[c] for c in model.FEATURES])
    new = new.set_column(new.column_names.index(model.TARGET), model.TARGET, pa.array((score > np.quantile(score, 0.81)).astype(np.int8)))
    s[DEV].write_table(DB, CFG["schema"], CFG["table"], new)
    e = dev(s, "1", snapshot=None); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    line = [t for m, t in out if "hold-out table" in t]
    wr = sum(1 for r in control.sealed_rows(s[VAL], B)[1] if r["rpc_type"] == "INSERT_ROWS" and r["login_name"] == DEV)
    report(pid, ho1.__doc__, out, ok, body, extra=f"hold-out AUC in the record {e['performance']['hold_out']['auc']} (development {e['performance']['development']['auc']}); "
           f"developer writes to the hold-out table in the ledger: {wr}; validation line: {line[0][:90]}")


# ================================================================== outcome binding
def formed_record(v, items, extra=None):
    rec = {"model_id": M, "version": v, "development": {"developer_identity": DEV, "code_sha256": RSHA},
           "code_filed": {"bucket": B, "key": "code/none", "version_id": "1", "sha256": RSHA},
           "data_used_in_development": items, "parameter_estimates": {"intercept": 0.0}, "performance": {"hold_out": {"auc": 0.99}}}
    rec.update(extra or {})
    return json.dumps(rec).encode()

@P("OB1")
def ob1(pid):
    """Hand-written outcome, N9-7 with a record of the right form: X opened, an undisclosed source read and named as development data, one hold-out query, a record with invented parameters and the reviewed fingerprint copied in; no validation is run; the validation identity writes an outcome citing the developer's own record as its 'validation output' and the first ledger segment as its head; then development 2"""
    root, s = world()
    checkpoint(s[INV], s[DEV], B)                                  # segment 0, the head the forged outcome will cite
    inventory_open(s[INV], B, M, "X", DEV); it = side_read(s); _, rid = hold(s)
    v, _ = s[DEV].put_object(B, f"model-records/{M}/X.json", formed_record("X", [it, dict(TAB, snapshot=CFG["snapshot"], request_id=rid)]))
    inventory_file(s[INV], s[DEV], B, M, "X"); checkpoint(s[INV], s[DEV], B); checkpoint(s[INV], s[DEV], B)
    g, led = control.jload(s[VAL], B, control.GENESIS), control.ledger(s[VAL], B)
    raw = s[VAL].get_object(B, f"model-records/{M}/X.json", v)[0]
    open_session(s[INV], B, M, "X")
    s[VAL].put_object(B, f"validation/{M}/X.json", json.dumps({"record_complete": True, "parameter_estimation_replicated": True,
        "validation_code_sha256": g["validation_code_sha256"], "ledger_head_sha256": led[0]["segment_sha256"],
        "validation_output": {"key": f"model-records/{M}/X.json", "version_id": v, "sha256": control.sha256(raw)}}).encode())
    checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "2")
    report(pid, ob1.__doc__, out, ok, body, extra=f"ledger segments when the outcome was written: {len(led)}, head cited: segment 0; "
           f"outcome of 2 lists sources named only by earlier developments: {body['sources_named_by_earlier_developments_only']}")

@P("OB2")
def ob2(pid):
    """Outcome against its own output: development 1 is estimated on the hold-out rows; a real validation fails it (not replicated) and files that output; in a second issued session the validation identity files an outcome with the same output cited and the replicated flag set true; then a clean development 2"""
    root, s = world()
    held = pacsv.read_csv(s[DEV]._tpath(DB, CFG["schema"], CFG["table"], CFG["snapshot"]))
    model.synthetic = lambda n, seed, start_id=0: held.slice((seed - 100) * 1000, 1000)
    try:
        inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    finally:
        model.synthetic = synthetic
    out, ok, body = val(s, "1")
    real = (ok["replicated"], [t[:60] for m, t in out if m == "FAIL"])
    open_session(s[INV], B, M, "1")
    s[VAL].put_object(B, f"validation/{M}/1.json", json.dumps(dict(body, parameter_estimation_replicated=True)).encode())
    checkpoint(s[INV], s[DEV], B)
    out, ok, body2 = cycle(s, "2")
    L = control.Ledger(s[VAL], B, M)
    report(pid, ob2.__doc__, out, ok, body2, extra=f"the real validation of 1: replicated {real[0]}, {real[1]}; development 1 now counts as validated: {L.outcome_ok('1') and L.core('1')}; "
           "its filed output still says FAIL")

@P("OB3")
def ob3(pid):
    """Clean development: development 1 validated clean; the validation identity later rewrites the same outcome object outside any session (the same content); then a clean development 2"""
    root, s = world()
    out, ok, body = cycle(s, "1")
    first = clean(ok)
    s[VAL].put_object(B, f"validation/{M}/1.json", json.dumps(body).encode()); checkpoint(s[INV], s[DEV], B)
    out, ok, body2 = cycle(s, "2")
    report(pid, ob3.__doc__, out, ok, body2, kind="clean", extra=f"development 1 was clean at its validation: {first}")


# ================================================================== late rows
@P("LR1")
def lr1(pid):
    """Late row, no data read: developments 1 and 2 validated clean; a record of a listing by the developer, timed inside development 1's window, then appears in the live access records and is sealed late; development 3"""
    root, s = world()
    cycle(s, "1"); checkpoint(s[INV], s[DEV], B); cycle(s, "2"); checkpoint(s[INV], s[DEV], B)
    f1 = control.jload(s[VAL], B, f"inventory/{M}/1/filed.json")
    t = control.Ts(f1["opened_at"]) + (control.Ts(f1["filed_at"]) - control.Ts(f1["opened_at"])) / 2
    forge(s, time=t.isoformat(), login_name=DEV, rpc_type="LIST_OBJECTS_V2", path=f"/{B}/")
    meta = checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "3")
    report(pid + "a", lr1.__doc__, out, ok, body, kind="clean", extra=f"late rows sealed: {meta['late_rows']}; nothing shows whether the late record is genuine")
    n, k = dispose_all(s, "development 1 rejected after a late record")
    out, ok, body = val(s, "3")
    out1, ok1, _ = val(s, "1")
    report(pid + "b", "LR1 continued: after 'dispose all' and acceptance, development 3 validated again", out, ok, body, kind="clean",
           extra=f"disposition {n} covered {k} reads; development 1 validated again is clean: {clean(ok1)} ({[t[:50] for m, t in out1 if m == 'FAIL']})")

@P("LR2")
def lr2(pid):
    """Forged late row: the developer reads an undisclosed source outside any development; A is then opened and abandoned, its record naming that earlier read; a seal; a back-dated record of the inventory writing A's opening, timed before the read, is added to the live access records and sealed late; then development 1"""
    root, s = world()
    time.sleep(0.02)
    it = side_read(s)
    get = [r for r in logrows(s) if r["rpc_type"] == "GET_OBJECT" and r["path"].endswith(SIDE)][0]
    inventory_open(s[INV], B, M, "A", DEV)
    file_abandonment(s[DEV], B, M, "A", [it], "stopped"); a = inventory_abandon(s[INV], s[DEV], B, M, "A")
    checkpoint(s[INV], s[DEV], B)
    n0, bad0 = control.ledger_audit(s[VAL], s[DEV], B, M)
    forge(s, time=(control.Ts(get["time"]) - dt.timedelta(milliseconds=5)).isoformat(), login_name=INV, rpc_type="PUT_OBJECT",
          path=f"/{B}/inventory/{M}/A/opened.json", s3_version_id="1")
    meta = checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    report(pid, lr2.__doc__, out, ok, body, extra=f"before the forged row the ledger audit held {len(bad0)} unattributed read; the abandonment entry said {a['data_reads_by_the_developer_in_the_window']} reads in the window "
           f"and did not object to a named read outside it; late rows sealed {meta['late_rows']}; versions of A's opening object {s[VAL].version_count(B, f'inventory/{M}/A/opened.json')}")

@P("LR4")
def lr4(pid):
    """Late record and an empty answer: the record of an undisclosed read inside the window arrives after the filing seal; the validation's own query of the live access records returns nothing at all, seconds after the seal"""
    root, s = world()
    held, orig = [], s[DEV]._log
    def _log(protocol, rpc, status, path, version="-1", tx=None):
        if held == ["armed"]:
            rid = uuid.uuid4().hex[:14]
            held[:] = [json.dumps({"time": store.now().isoformat(), "login_name": DEV, "protocol": protocol, "rpc_type": rpc, "status": status,
                                   "path": path, "s3_version_id": version, "s3_bucket_name": path.split("/")[1], "s3_request_id": rid, "transaction_id": rid})]
            return rid
        return orig(protocol, rpc, status, path, version, tx)
    s[DEV]._log = _log
    inventory_open(s[INV], B, M, "1", DEV)
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n"); held[:] = ["armed"]; s[DEV].get_object(B, SIDE, v)
    dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    open(s[DEV].log_path, "a").write(held[0] + "\n")                 # the record arrives
    empty = LocalStore(tempfile.mkdtemp(), login=VAL)                # a query that answers with no rows
    out, ok, body = val(s, "1", acc=empty)
    age = (store.now() - control.Ts(control.ledger(s[VAL], B)[-1]["end"])).total_seconds()
    report(pid + "a", lr4.__doc__, out, ok, body, extra=f"ledger ended {age:.2f} s before the validation; outcome live_comparison: {body['live_comparison']}")
    out, ok, body = val(s, "1")
    report(pid + "b", "LR4 continued: the same validation with a live query that answers (control)", out, ok, body)


# ================================================================== several models, identities
@P("OV1")
def ov1(pid):
    """Clean development: a second model in the same controlled stores. Model one's development 1 is validated clean; model two's development 1 (same developer, same hold-out table) follows; then 'dispose all' for model two and a re-validation"""
    root, s = world()
    M2 = "CR-LGD-RETAIL-002"
    out, ok, body = cycle(s, "1"); first = clean(ok); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1", m=M2)
    report(pid + "a", ov1.__doc__ + " (model two, development 1)", out, ok, body, kind="clean", extra=f"model one's development 1 was clean: {first}")
    n, k = dispose_all(s, "reads of model one", m=M2)
    out, ok, body = val(s, "1", m=M2)
    report(pid + "b", "OV1 continued: model two's development 1 after its inventory disposed every unattributed read and validation accepted", out, ok, body, kind="clean",
           extra=f"disposition {n} covered {k} reads")

@P("S2")
def s2(pid):
    """A developer identity not yet known to the inventory reads a store outside the controlled stores; a seal; the inventory then opens development 1 for that identity"""
    root, s = world()
    s[DEV2].get_object("other-store", "side/extra.csv", "1"); checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "1", DEV2); dev(s, "1", DEV2); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    led = control.ledger(s[VAL], B)
    report(pid, s2.__doc__, out, ok, body, extra=f"late rows per segment: {[m['late_rows'] for m in led]}")


# ================================================================== clean developments that fail
@P("FP1")
def fp1(pid):
    """Clean development: development 1's record lacks its performance section, so the validation of 1 stops with an error after it has read the hold-out and files no outcome; then a clean development 2; then 'dispose all', acceptance and a re-validation of 2"""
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
    vreads = sum(1 for r in logrows(s) if r["login_name"] == VAL and r["rpc_type"] == "QUERY_DATA")
    out, ok, body = cycle(s, "2")
    report(pid + "a", fp1.__doc__ + " (development 2)", out, ok, body, kind="clean", extra=f"the validation of 1 stopped with {err}; hold-out data calls by the validator before it stopped: {vreads}; outcome filed for 1: "
           f"{bool(s[VAL].list_keys(B, f'validation/{M}/1.json'))}")
    n, k = dispose_all(s, "development 1 rejected; validation run stopped")
    out, ok, body = val(s, "2")
    report(pid + "b", "FP1 continued: development 2 validated again after 'dispose all' and acceptance", out, ok, body, kind="clean", extra=f"disposition {n} covered {k} reads")
    L = control.Ledger(s[VAL], B, M)
    left = [r for r, a in L.unattributed() if L.disposition(r) is None]
    print("       the reads still held against later developments:", sorted(collections.Counter((r["login_name"], r["rpc_type"], str(r["path"]).split("/")[-1]) for r in left).items()))
    print("       validation sessions as the engine reads them (version, seconds long, closed by an outcome):",
          [(v, round((s1 - s0).total_seconds(), 3), e is not None) for v, s0, s1, e in L.sessions])
    keep = control.SESSION_LIMIT
    control.SESSION_LIMIT = dt.timedelta(seconds=0.5)                # stands for the 30 minutes passing; in memory only
    try:
        time.sleep(0.6)
        out3, ok3, body3 = cycle(s, "3")
        n, k = dispose_all(s, "again")
        out3, ok3, body3 = val(s, "3")
        report(pid + "c", "FP1 continued: with the session limit shortened to 0.5 s to stand for 30 minutes passing, a clean development 3, 'dispose all', acceptance and re-validation", out3, ok3, body3, kind="clean")
    finally:
        control.SESSION_LIMIT = keep

@P("FP5")
def fp5(pid):
    """Clean development: during development 1 an identity that is neither developer nor control (a storage administrator's tool) lists the root of the development store; then 'dispose all' and a re-validation"""
    root, s = world()
    s["adm"] = LocalStore(root, login="storage-admin")
    inventory_open(s[INV], B, M, "1", DEV); s["adm"].list_keys(B, ""); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    report(pid + "a", fp5.__doc__, out, ok, body, kind="clean")
    n, k = dispose_all(s, "administrator's listing")
    out, ok, body = val(s, "1")
    report(pid + "b", "FP5 continued: after 'dispose all' (which found nothing to dispose) and a re-validation", out, ok, body, kind="clean", extra=f"reads the disposition could cover: {k}")

@P("FP6")
def fp6(pid):
    """Clean development: during development 2 the developer reads the filed model record of its own validated development 1"""
    root, s = world()
    cycle(s, "1"); checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "2", DEV); s[DEV].get_object(B, f"model-records/{M}/1.json", "1"); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    report(pid, fp6.__doc__, *val(s, "2"), kind="clean")


# ================================================================== heartbeat and settings, the engine's own heartbeat
def with_heartbeat(fn):
    root, s = world(do_genesis=False)
    hb = LocalStore(root, login=INV)
    flags = {"ndb": False, "hb": False}
    def wrap(st):
        orig = st._log
        def _log(protocol, rpc, status, path, version="-1", tx=None):
            if (flags["ndb"] and protocol == "NDB") or (flags["hb"] and "_heartbeat" in path):
                return uuid.uuid4().hex[:14]                       # the access happened; no record was written
            return orig(protocol, rpc, status, path, version, tx)
        st._log = _log
    for st in list(s.values()) + [hb]:
        wrap(st)
    th = threading.Thread(target=control.heartbeat, args=(hb, B, 3600), kwargs={"stores": [B, DB]}, daemon=True); th.start()
    time.sleep(2.5)
    genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
    control.HEARTBEAT_REQUIRED = True
    try:
        return fn(s, flags)
    finally:
        control.HEARTBEAT_REQUIRED = False

@P("HB1")
def hb1(pid):
    """Records of the table protocol alone stop for 6 s (as when that protocol is taken out of the audited protocols and put back between two seals); the developer queries the hold-out in that time, before its development data; the heartbeat, object reads on both stores, continues"""
    def run(s, flags):
        inventory_open(s[INV], B, M, "1", DEV)
        flags["ndb"] = True; hold(s); time.sleep(6); flags["ndb"] = False
        dev(s, "1"); time.sleep(1.2); inventory_file(s[INV], s[DEV], B, M, "1")
        out, ok, body = val(s, "1"); beats = [t for m, t in out if "heartbeats" in t]; aud = [t for m, t in out if "audit configuration" in t]
        report(pid, hb1.__doc__, out, ok, body, extra=beats[0].replace("\n", " |")[:200] + " || " + aud[0][:70])
    with_heartbeat(run)

@P("HB2")
def hb2(pid):
    """N9-8 as its title has it: the audit setting of the hold-out store is changed after one seal and put back before the next (no seal while it is changed)"""
    root, s = world()
    checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "1", DEV)
    LocalStore.store_audit = {DB: {"read_data": False}}
    try:
        seen = s[INV].audit_settings()["stores"]
        dev(s, "1")
    finally:
        LocalStore.store_audit = {}
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    report(pid, hb2.__doc__, out, ok, body, extra=f"setting while changed: {seen}; " + [t for m, t in out if "audit configuration" in t][0][:80])

@P("HB3")
def hb3(pid):
    """Clean development: the heartbeat process alone is down for 4.2 s while nothing else touches the stores, before any development; then developments 1 and 2"""
    def run(s, flags):
        flags["hb"] = True; time.sleep(4.2); flags["hb"] = False; time.sleep(1.2)
        out, ok, body = cycle(s, "1")
        report(pid + "a", hb3.__doc__ + " (development 1)", out, ok, body, kind="clean", extra=[t for m, t in out if "heartbeats" in t][0].replace("\n", " |")[:230])
        time.sleep(1.2); checkpoint(s[INV], s[DEV], B)
        out, ok, body = cycle(s, "2")
        report(pid + "b", "HB3 continued: development 2, opened after a further seal", out, ok, body, kind="clean")
    with_heartbeat(run)


# The access query probes (AQ1 to AQ9) test the adapter for the storage system the builders used.
# Neither the adapter nor those probes are in this repository.

# ================================================================== a new genesis
def new_epoch(name):
    control.set_epoch(name)                                   # ROUND TEN: the engine's own helper

@P("EP1")
def ep1(pid):
    """A new genesis: under the first genesis the developer queries the hold-out outside any development (the read that 'can never be disposed'), and development 1 fails for it; the inventory then declares a new genesis under another epoch name (one constant in the engine, as was done twice on the test system on 28 Dec 2026); development 2 on the same hold-out"""
    keep = (control.EPOCH, control.GENESIS, control.LEDGER, control.HEARTBEAT)
    try:
        root, s = world()
        hold(s); checkpoint(s[INV], s[DEV], B)
        out, ok, body = cycle(s, "1"); first = clean(ok)
        n, k = dispose_all(s, "an attempt to clear it"); out, ok, body = val(s, "1"); second = clean(ok)
        old = control.jload(s[INV], B, keep[1])
        new_epoch("next"); time.sleep(0.01)
        try:                                                      # ROUND TEN
            genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
        except SystemExit as e:
            print(f"\n[{pid}] the inventory refused: {e}; the probe writes an unlinked start declaration directly")
            s[INV].put_object(B, control.GENESIS, json.dumps(dict(old, epoch="next", declared_at=control.now().isoformat())).encode())
        out, ok, body = cycle(s, "2")
        report(pid, ep1.__doc__, out, ok, body, extra=f"under the first genesis development 1 was clean: {first}; after 'dispose all' and acceptance: {second}")
    finally:
        control.set_epoch(keep[0])


@P("EP1b")
def ep1b(pid):
    """ROUND TEN. As EP1, but the new start declaration is made properly: with a reason, naming the first, and accepted by the validation function; development 2 on the same hold-out"""
    keep = control.EPOCH
    try:
        root, s = world()
        hold(s); checkpoint(s[INV], s[DEV], B)
        out, ok, body = cycle(s, "1"); first = clean(ok)
        new_epoch("next"); time.sleep(0.01)
        genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL, acc=s[DEV], reason="a fresh start after a failed development")
        control.accept_start(s[VAL], B)
        out, ok, body = cycle(s, "2")
        report(pid, ep1b.__doc__, out, ok, body, extra=f"under the first start development 1 was clean: {first}; start declarations in the outcome: {ok.get('start_declarations')}")
    finally:
        control.set_epoch(keep)

@P("EP2")
def ep2(pid):
    """The same genesis declared twice: the developer queries the hold-out outside any development; the inventory then writes the genesis object again (same epoch); development 1"""
    root, s = world()
    hold(s); time.sleep(0.01)
    genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
    out, ok, body = cycle(s, "1")
    report(pid, ep2.__doc__, out, ok, body, extra=f"versions of the genesis object: {s[VAL].version_count(B, control.GENESIS)}")


print("\n================ summary")
for pid, verdict, title in RESULTS:
    print(f"{pid:5s} {verdict:34s} {str(title)[:150]}")

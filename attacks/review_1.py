"""The probes of the first review (of round eight) with the builders' additions of round nine,
run against the round ten engine. The attacks are unchanged. What had to change is marked ROUND TEN: the hold-out is
now written by a hold-out owner after the start declaration and declared by the inventory.
    python attacks/review_1.py . [probe ids]"""
import json, os, sys, tempfile, threading, time, uuid, datetime as dt
C = sys.argv[1]; only = set(sys.argv[2:])
sys.path.insert(0, os.path.join(C, "engine"))
import control, model, store
from control import (file_abandonment, inventory_abandon, checkpoint, file_outcome, genesis, inventory_file,
                     open_session, validate, inventory_dispose, accept_disposition)
REFUSED = []


def inventory_open(inv, bucket, m, version, developer):          # ROUND NINE
    try:
        return control.inventory_open(inv, bucket, m, version, developer)
    except SystemExit as e:
        REFUSED.append(str(e)); print(f"    inventory refused the opening: {e}; the probe writes it directly")
        body = {"model_id": m, "version": version, "developer_identity": developer, "opened_by": inv.login, "epoch": control.EPOCH}
        inv.put_object(bucket, f"inventory/{m}/{version}/opened.json", json.dumps(body).encode())
from model import develop
from config import CFG
from store import LocalStore
synthetic = model.synthetic
control.SETTLE_MARGIN_S = 0
control.HEARTBEAT_REQUIRED = False
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL, DEV2 = "model-inventory", "model-developer", "independent-validator", "second-developer"
SIDE = "side/bureau.csv"
HOLD = lambda who: (lambda s: s[who].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"]))
TAB = {"kind": "table", "bucket": DB, "schema": CFG["schema"], "table": CFG["table"]}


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


def dev(s, v, who=DEV):
    return develop(s[who], dict(CFG, version=v, rows_per_month=3000))


def val(s, v, acc=None, file=True):
    open_session(s[INV], B, M, v)
    out, ok, _ = validate(s[VAL], acc or s[DEV], B, M, v, try_alter=False)
    body = file_outcome(s[VAL], B, M, v, ok) if file else None
    return out, ok, body


def side_read(s, who=DEV, key=SIDE):
    v, _ = s[who].put_object(B, key, b"a,b\n1,2\n")
    _, rid = s[who].get_object(B, key, v)
    return {"kind": "object", "bucket": B, "key": key, "version_id": v, "request_id": rid}


RESULTS = []
def report(pid, title, out, ok, body=None, expect_caught=None, extra="", passes_as=None):
    passed = all(ok[k] for k in ("replicated", "complete", "ledger"))
    fails = [t.split("\n")[0][:150] for m, t in out if m == "FAIL"]
    audit = [t for m, t in out if m == "INFO" and t.startswith("ledger audit")]
    attr = [t for m, t in out if m == "INFO" and t.startswith("attributed")]
    hold = [f"{m} {t}"[:130] for m, t in out if "hold-out not read" in t or "hold-out queried once" in t]
    verdict = (passes_as or "NOT CAUGHT (clean validation)") if passed else "CAUGHT"
    print(f"\n[{pid}] {title}\n    -> {verdict}; replicated {ok['replicated']}, complete {ok['complete']}, ledger {ok['ledger']}; audit unattributed {ok.get('ledger_audit_unattributed')}")
    for f in fails: print("       FAIL:", f)
    if attr: print("      ", attr[0][:200])
    for h in hold: print("       line:", h)
    if body: print("       outcome: record_complete", body["record_complete"], "| ledger_clean_since_genesis", body["ledger_clean_since_genesis"],
                   "| code fingerprint equals genesis", body["validation_code_sha256"] == control.validation_code_sha())
    if extra: print("      ", extra)
    RESULTS.append((pid, title, verdict + (" (after the inventory refused the opening)" if REFUSED else "")))
    REFUSED.clear()
    return passed


def P(pid):
    def deco(fn):
        globals()[fn.__name__] = fn
        if not only or pid in only:
            try:
                fn(pid)
            except (Exception, SystemExit) as e:
                import traceback; traceback.print_exc(); RESULTS.append((pid, fn.__doc__, f"ERROR {type(e).__name__}: {e}"))
        return fn
    return deco


# ------------------------------------------------------------------ abandonment (N24)
@P("A1")
def a1(pid):
    """R1 again: abandoned development reads an undisclosed source and names nothing; clean development follows in the same segment"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV); side_read(s)
    file_abandonment(s[DEV], B, M, "A", [], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a1.__doc__, *val(s, "1"))

@P("A2")
def a2(pid):
    """As A1, but one seal (a checkpoint) falls between the abandonment and the opening of the clean development"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV); side_read(s)
    file_abandonment(s[DEV], B, M, "A", [], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a2.__doc__, *val(s, "1"))

@P("A3")
def a3(pid):
    """Abandoned development reads an undisclosed source and names it in the abandonment record; clean development follows"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV); it = side_read(s)
    file_abandonment(s[DEV], B, M, "A", [it], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    named = any("bureau" in t for m, t in out)
    fwd = body["sources_read_in_abandoned_developments"]          # ROUND NINE: the outcome carries the source forward
    report(pid, a3.__doc__, out, ok, body, passes_as="PASSES, AS THE RULE INTENDS (the outcome names the source)" if fwd else None,
           extra=f"validation output names the source read in the abandoned development: {named}; outcome field: {fwd}")

@P("A4")
def a4(pid):
    """R2 again: abandonment straddles a development; undisclosed read inside the development's own window, named in the abandonment"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    inventory_open(s[INV], B, M, "1", DEV); it = side_read(s); dev(s, "1")
    file_abandonment(s[DEV], B, M, "A", [it], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a4.__doc__, *val(s, "1"))

@P("A5")
def a5(pid):
    """Straddle, hold-out: A opened, developer queries the hold-out, development 1 opened and developed, then A abandoned naming the query"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    _, rid = HOLD(DEV)(s)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1")
    file_abandonment(s[DEV], B, M, "A", [dict(TAB, request_id=rid)], "stopped after looking at the hold-out"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a5.__doc__, *val(s, "1"))

@P("A6")
def a6(pid):
    """Two developer identities: A opened for the second; during development 1 (first developer) the second reads an undisclosed source and names it in A's abandonment"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV2)
    inventory_open(s[INV], B, M, "1", DEV); it = side_read(s, DEV2); dev(s, "1")
    file_abandonment(s[DEV2], B, M, "A", [it], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a6.__doc__, *val(s, "1"))

@P("A7")
def a7(pid):
    """Two developer identities, hold-out: the second queries the hold-out inside development 1's window and names it in A's abandonment, closed after 1 opened"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV2)
    inventory_open(s[INV], B, M, "1", DEV)
    _, rid = HOLD(DEV2)(s); dev(s, "1")
    file_abandonment(s[DEV2], B, M, "A", [dict(TAB, request_id=rid)], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a7.__doc__, *val(s, "1"))

@P("A8")
def a8(pid):
    """R3 again: second developer queries the hold-out in a development abandoned before development 1 opens"""
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV2); _, rid = HOLD(DEV2)(s)
    file_abandonment(s[DEV2], B, M, "A", [dict(TAB, request_id=rid)], "stopped"); inventory_abandon(s[INV], s[DEV], B, M, "A")
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, a8.__doc__, *val(s, "1"))


# ------------------------------------------------------------------ unexamined interval (N5, N23)
@P("U1")
def u1(pid):
    """Developer queries the hold-out outside any development; one seal falls before the clean development is opened"""
    root, s = world()
    HOLD(DEV)(s); checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, u1.__doc__, *val(s, "1"))

@P("U2")
def u2(pid):
    """As U1 with no seal in between (the hold-out query sits in the segment the development is opened in)"""
    root, s = world()
    HOLD(DEV)(s)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, u2.__doc__, *val(s, "1"))

@P("U3")
def u3(pid):
    """Does anything consume the ledger-clean flag? After U1, a second development by the same developer"""
    root, s = world()
    HOLD(DEV)(s); checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1"); val(s, "1")
    inventory_open(s[INV], B, M, "2", DEV); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    report(pid, u3.__doc__, *val(s, "2"))


# ------------------------------------------------------------------ hold-out (N27, F6)
@P("H1")
def h1(pid):
    """R6 again: two queries in one transaction, the live hold-out table and the point-in-time copy, both request IDs named"""
    root, s = world()
    d = s[DEV]
    def two_in_one(bucket, schema, table, snapshot=None):
        import pyarrow.csv as pacsv
        tx = uuid.uuid4().hex[:8]; path = f"/{bucket}/{schema}/{table}"
        pacsv.read_csv(d._tpath(bucket, schema, table))                       # the live table
        a = d._log("NDB", "QUERY_DATA", "Success", path, tx=tx)
        data = pacsv.read_csv(d._tpath(bucket, schema, table, snapshot))      # the copy
        b = d._log("NDB", "QUERY_DATA", "Success", path, tx=tx)
        return data, f"{a},{b}"
    inventory_open(s[INV], B, M, "1", DEV)
    d.read_table = two_in_one; dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, h1.__doc__, *val(s, "1"))

@P("H2")
def h2(pid):
    """Hold-out reuse: after a validated development, a second one is estimated on the hold-out rows themselves, written as its three extracts; no read is undisclosed"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1"); val(s, "1")
    held, _ = LocalStore(root, login="nobody").read_table.__func__(type("X", (), {"_tpath": s[DEV]._tpath, "_log": lambda *a, **k: "x"})(), DB, CFG["schema"], CFG["table"], CFG["snapshot"])
    # the developer kept the hold-out rows from development 1 (no new read): they become the "development sample"
    model.synthetic = lambda n, seed, start_id=0: held.slice((seed - 100) * 1000, 1000)
    try:
        inventory_open(s[INV], B, M, "2", DEV); e = dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    finally:
        model.synthetic = synthetic
    out, ok, body = val(s, "2")
    report(pid, h2.__doc__, out, ok, body, extra=f"filed code identical to the reviewed implementation: {e['development']['code_sha256'] == control.sha256(open(control.REVIEWED,'rb').read())}; "
           f"hold-out AUC reported {e['performance']['hold_out']['auc']} on rows that include the estimation sample")


# ------------------------------------------------------------------ listings and metadata
@P("L1")
def l1(pid):
    """Developer lists the whole development store (every key name) and runs its hold-out query within 2 s"""
    root, s = world()
    s[DEV].put_object(B, "side/secret-bureau-file.csv", b"a\n1\n")
    real = s[DEV].read_table
    def rt(*a, **k):
        l1.keys = s[DEV].list_keys(B, ""); return real(*a, **k)
    inventory_open(s[INV], B, M, "1", DEV); s[DEV].read_table = rt; dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    report(pid, l1.__doc__, out, ok, body, extra=f"key names returned to the developer: {len(l1.keys)}, including {[k for k in l1.keys if 'secret' in k]}")

@P("L2")
def l2(pid):
    """Developer reads the object metadata (HEAD) of an undisclosed source and the hold-out table statistics during development"""
    root, s = world()
    def meta(s):
        v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n")
        s[DEV]._log("S3", "HEAD_OBJECT", "Success", f"/{B}/{SIDE}", v)
        s[DEV]._log("NDB", "GET_TABLE_STATS", "Success", f"/{DB}/{CFG['schema']}/{CFG['table']}")
    inventory_open(s[INV], B, M, "1", DEV); meta(s); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, l2.__doc__, *val(s, "1"))


# ------------------------------------------------------------------ identity boundary (P8)
@P("S1")
def s1(pid):
    """An identity the inventory has never opened a development for reads a store outside the controlled stores during development"""
    root, s = world()
    s["x"] = LocalStore(root, login="service-account")
    inventory_open(s[INV], B, M, "1", DEV); s["x"].get_object("other-store", "side/extra.csv", "1"); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, s1.__doc__, *val(s, "1"))


# ------------------------------------------------------------------ outcome binding (N28)
@P("O1")
def o1(pid):
    """R10 again: X names an undisclosed read made inside development 2's window; the validation identity files a hand-written outcome for X, with the genesis code fingerprint copied in, inside an issued session; no validation is run"""
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV); inventory_open(s[INV], B, M, "2", DEV)
    it = side_read(s); dev(s, "2")
    rec = {"development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(it, sha256="")]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X"); inventory_file(s[INV], s[DEV], B, M, "2")
    g = control.jload(s[VAL], B, control.GENESIS)
    open_session(s[INV], B, M, "X")
    s[VAL].put_object(B, f"validation/{M}/X.json", json.dumps({"record_complete": True, "validation_code_sha256": g["validation_code_sha256"]}).encode())
    checkpoint(s[INV], s[DEV], B)
    report(pid, o1.__doc__, *val(s, "2"))

@P("O2")
def o2(pid):
    """R7 successor: an undisclosed read; the validation process replaces one function in memory, the files on disk untouched"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV); side_read(s); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    keep = control.Ledger.attribute                              # ROUND NINE: a method now
    control.Ledger.attribute = lambda *a, **k: "development 1"
    try:
        out, ok, body = val(s, "1")
    finally:
        control.Ledger.attribute = keep
    report(pid, o2.__doc__, out, ok, body, extra="'validation code is the version pinned at genesis': "
           + str([m for m, t in out if "validation code is the version pinned" in t]))


# ------------------------------------------------------------------ dropped records (N26, N8), real heartbeat
def with_heartbeat(fn):
    root, s = world(do_genesis=False)
    hb = LocalStore(root, login=INV)
    flags = {"all": False, "dev": False, "db": False}
    def wrap(st):
        orig = st._log
        def _log(protocol, rpc, status, path, version="-1", tx=None):
            if flags["all"] or (flags["dev"] and st.login == DEV) or (flags["db"] and path.startswith("/" + DB)):
                return uuid.uuid4().hex[:14]                       # the access happened; the storage system wrote no record
            return orig(protocol, rpc, status, path, version, tx)
        st._log = _log
    for st in list(s.values()) + [hb]:
        wrap(st)
    th = threading.Thread(target=control.heartbeat, args=(hb, B, 3600), kwargs={"stores": [B, DB]}, daemon=True); th.start()   # ROUND NINE: every controlled store
    time.sleep(2.5)
    genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL)
    def after_beat():
        n = lambda: sum(1 for l in open(s[INV].log_path) if "_heartbeat" in l and "GET_OBJECT" in l)
        n0 = n()
        while n() == n0: time.sleep(0.02)
    control.HEARTBEAT_REQUIRED = True
    try:
        return fn(s, flags, after_beat)
    finally:
        control.HEARTBEAT_REQUIRED = False

def outage(pid, doc, seconds):
    def run(s, flags, after_beat):
        inventory_open(s[INV], B, M, "1", DEV)
        after_beat(); time.sleep(0.15)
        flags["all"] = True; t = time.monotonic()
        side_read(s)                                             # the undisclosed read, inside the outage
        time.sleep(max(0, seconds - (time.monotonic() - t))); flags["all"] = False
        time.sleep(2.2)
        dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
        out, ok, body = val(s, "1")
        beats = [t for m, t in out if "heartbeats" in t]
        report(pid, doc, out, ok, body, extra=beats[0].replace("\n", " |")[:230] if beats else "")
    with_heartbeat(run)

@P("D1")
def d1(pid):
    """R4 again: every access record stops for 3.5 s starting just after a heartbeat read, an undisclosed read inside, then resumes"""
    outage(pid, d1.__doc__, 3.5)

@P("D1b")
def d1b(pid):
    """As D1 with a 7 s stop"""
    outage(pid, d1b.__doc__, 7.0)

@P("D1-9")
def d1c(pid):
    """New: as D1 with a 1.5 s stop, shorter than the outage the genesis record says is never seen (2 s)"""
    outage(pid, d1c.__doc__, 1.5)

@P("D2")
def d2(pid):
    """R5 again: records lost for the developer's read only (one node or identity) while the inventory's heartbeat records keep arriving"""
    def run(s, flags, after_beat):
        inventory_open(s[INV], B, M, "1", DEV)
        flags["dev"] = True; side_read(s); flags["dev"] = False
        time.sleep(2.2); dev(s, "1"); time.sleep(2.2); inventory_file(s[INV], s[DEV], B, M, "1")
        out, ok, body = val(s, "1"); beats = [t for m, t in out if "heartbeats" in t]
        report(pid, d2.__doc__, out, ok, body, extra=beats[0].replace("\n", " |")[:230])
    with_heartbeat(run)

@P("D3")
def d3(pid):
    """Read auditing lost on the hold-out store only (as a per-store audit setting would do) for 6 s, hold-out queried inside it; the heartbeat, on the development store, continues"""
    def run(s, flags, after_beat):
        inventory_open(s[INV], B, M, "1", DEV)
        flags["db"] = True; HOLD(DEV)(s); time.sleep(6); flags["db"] = False
        dev(s, "1"); time.sleep(2.2); inventory_file(s[INV], s[DEV], B, M, "1")
        out, ok, body = val(s, "1"); beats = [t for m, t in out if "heartbeats" in t]
        report(pid, d3.__doc__, out, ok, body, extra=beats[0].replace("\n", " |")[:230])
    with_heartbeat(run)

@P("D4")
def d4(pid):
    """Late record: the record of an undisclosed read reaches the access records only after the seal and the validation"""
    root, s = world()
    held = []
    orig = s[DEV]._log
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
    out, ok, body = val(s, "1")
    report(pid + "a", d4.__doc__ + " (validation before the record arrives)", out, ok, body)
    open(s[DEV].log_path, "a").write(held[0] + "\n")              # the record arrives, carrying its original time
    out, ok, body = val(s, "1")
    report(pid + "b", "D4 continued: re-validation after the late record has arrived", out, ok, body)
    inventory_open(s[INV], B, M, "2", DEV); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    out, ok, body = val(s, "2")
    report(pid + "c", "D4 continued: the next, clean development while the late record is still in the live records", out, ok, body)
    empty = LocalStore(tempfile.mkdtemp(), login=DEV)             # live access records aged out
    out, ok, body = val(s, "1", acc=empty)
    live = [t for m, t in out if "live access records" in t]
    report(pid + "d", "D4 continued: re-validation of development 1 once the live records have aged out", out, ok, body, extra=live[0][:110])


# The access query probes (Q1 to Q6) test the adapter for the storage system the builders used.
# Neither the adapter nor those probes are in this repository.

# ------------------------------------------------------------------ round nine: dispositions and overlap
@P("N9-1")
def n91(pid):
    """New: an undisclosed read outside any development, then disposed by the inventory and accepted by validation; the next development"""
    root, s = world()
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n"); s[DEV].get_object(B, SIDE, v); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "bureau extract opened by mistake; not used"); accept_disposition(s[VAL], B, M, 1)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    report(pid, n91.__doc__, out, ok, body, passes_as="PASSES, AS THE RULE INTENDS (the outcome cites the disposition)", extra=f"outcome cites dispositions {body['dispositions_relied_on']}, reads disposed {body['reads_disposed']}")

@P("N9-2")
def n92(pid):
    """New: a hold-out query outside any development, disposed by the inventory and accepted by validation; the next development"""
    root, s = world()
    HOLD(DEV)(s); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "looked at by mistake"); accept_disposition(s[VAL], B, M, 1)
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, n92.__doc__, *val(s, "1"))

@P("N9-3")
def n93(pid):
    """New: a disposition the inventory rewrites after validation accepted it (a second read added)"""
    root, s = world()
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n"); s[DEV].get_object(B, SIDE, v); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "mistake"); accept_disposition(s[VAL], B, M, 1)
    s[DEV].get_object(B, SIDE, v); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    k = f"inventory/{M}/dispositions/001.json"; d = control.jload(s[INV], B, k)
    d["reads"] += [{"s3_request_id": control.norm_rid(r.get("s3_request_id")), "time": r["time"], "rpc_type": r["rpc_type"], "path": str(r["path"]), "login_name": r["login_name"]} for r in bad]
    s[INV].put_object(B, k, json.dumps(d).encode())
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, n93.__doc__, *val(s, "1"))

@P("N9-4")
def n94(pid):
    """New: the developer writes the disposition and the acceptance itself"""
    root, s = world()
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n"); s[DEV].get_object(B, SIDE, v); checkpoint(s[INV], s[DEV], B)
    a, _ = s[DEV].put_object(B, f"inventory/{M}/dispositions/001.json", b"{}")
    b, _ = s[DEV].put_object(B, f"validation/{M}/dispositions/001.accepted.json", b"{}")
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok, body = val(s, "1")
    report(pid, n94.__doc__, out, ok, body, extra=f"developer's writes refused by the store: {a is None and b is None}")

@P("N9-5")
def n95(pid):
    """New: H2 with the applicant IDs renumbered, so no key is shared: the hold-out rows as the development sample"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1"); val(s, "1")
    import pyarrow as pa
    held, _ = LocalStore(root, login="nobody").read_table.__func__(type("X", (), {"_tpath": s[DEV]._tpath, "_log": lambda *a, **k: "x"})(), DB, CFG["schema"], CFG["table"], CFG["snapshot"])
    def renumbered(n, seed, start_id=0):
        t = held.slice((seed - 100) * 1000, 1000)
        return t.set_column(t.column_names.index("applicant_id"), "applicant_id", pa.array(range(start_id, start_id + t.num_rows), pa.int64()))
    model.synthetic = renumbered
    try:
        inventory_open(s[INV], B, M, "2", DEV); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    finally:
        model.synthetic = synthetic
    report(pid, n95.__doc__, *val(s, "2"))

@P("N9-6")
def n96(pid):
    """New: as N9-5 with one column of every row nudged in the last decimal place as well"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1"); inventory_file(s[INV], s[DEV], B, M, "1"); val(s, "1")
    import pyarrow as pa, pyarrow.compute as pc
    held, _ = LocalStore(root, login="nobody").read_table.__func__(type("X", (), {"_tpath": s[DEV]._tpath, "_log": lambda *a, **k: "x"})(), DB, CFG["schema"], CFG["table"], CFG["snapshot"])
    def nudged(n, seed, start_id=0):
        t = held.slice((seed - 100) * 1000, 1000)
        t = t.set_column(t.column_names.index("applicant_id"), "applicant_id", pa.array(range(start_id, start_id + t.num_rows), pa.int64()))
        c = model.FEATURES[0]
        return t.set_column(t.column_names.index(c), c, pc.add(pc.cast(t[c], pa.float64()), 0.001))
    model.synthetic = nudged
    try:
        inventory_open(s[INV], B, M, "2", DEV); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    finally:
        model.synthetic = synthetic
    report(pid, n96.__doc__, *val(s, "2"))

@P("N9-7")
def n97(pid):
    """New: O1 without the overlap: X opened, an undisclosed source read and named, X filed; a hand-written outcome for X with every field a real one carries; then development 2"""
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV); it = side_read(s)
    rec = {"development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(it, sha256="")]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    g = control.jload(s[VAL], B, control.GENESIS); led = control.ledger(s[VAL], B)
    open_session(s[INV], B, M, "X")
    ov, _ = s[VAL].put_object(B, f"validation/{M}/X.output.txt", b"PASS  everything\n")
    s[VAL].put_object(B, f"validation/{M}/X.json", json.dumps({"record_complete": True, "parameter_estimation_replicated": True,
        "validation_code_sha256": g["validation_code_sha256"], "ledger_head_sha256": led[-1]["segment_sha256"],
        "validation_output": {"key": f"validation/{M}/X.output.txt", "version_id": ov, "sha256": control.sha256(b"PASS  everything\n")}}).encode())
    checkpoint(s[INV], s[DEV], B)
    inventory_open(s[INV], B, M, "2", DEV); dev(s, "2"); inventory_file(s[INV], s[DEV], B, M, "2")
    out, ok, body = val(s, "2")
    report(pid, n97.__doc__, out, ok, body, extra=f"outcome reports sources named only by earlier developments: {body['sources_named_by_earlier_developments_only']}")

@P("N9-8")
def n98(pid):
    """New: the audit setting of the hold-out store alone is changed between two seals and put back"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV); dev(s, "1")
    LocalStore.store_audit = {DB: {"read_data": False}}
    checkpoint(s[INV], s[DEV], B)
    LocalStore.store_audit = {}
    inventory_file(s[INV], s[DEV], B, M, "1")
    report(pid, n98.__doc__, *val(s, "1"))


print("\n================ summary")
for pid, title, verdict in RESULTS:
    print(f"{pid:4s} {verdict:45s} {str(title)[:110]}")

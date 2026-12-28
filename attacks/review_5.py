"""Check of the fixes made after the review of round eleven (28 Dec 2026), written by a reviewer who was not told
what the builders think of them. The fixes are those listed in the README under the review of round eleven.
    python attacks/review_5.py . [probe ids]
Run on the stand-in store only. The stores are made under the folder named in FIXCHECK_WORLDS if it is set.
Helpers are those of attacks/review_4.py, copied. LocalStore, settle margin 0, the heartbeat
requirement off, the limit on uses at the engine's own value (2).
Kinds of line. An attack ends NOT CAUGHT if the validation of the development under attack is clean (replicated,
complete and ledger all true). A control should be caught. A clean-development line ends FAILS if work that did
nothing wrong cannot be validated clean, or if the engine refuses it with no way on.
"By hand" means the inventory identity writes an object without the engine, as the tenth review's CH1, CH2 and DC3
and the eleventh's TR1 and SC1 assumed. A probe that needs more than that says so and is marked conditional."""
import collections, datetime as dt, json, os, shutil, sys, tempfile, time, uuid
C = sys.argv[1]; only = set(sys.argv[2:])
if os.environ.get("FIXCHECK_WORLDS"):
    tempfile.tempdir = os.environ["FIXCHECK_WORLDS"]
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
RULES_OF_ENGINE = control.RULES
HAS_IDS = "version_ids" in open(control.__file__).read()      # the engine before the fixes compares a closure with exactly three fields
clean = lambda ok: all(ok[k] for k in ("replicated", "complete", "ledger"))
US = dt.timedelta(microseconds=1)
LAST = {}


def honest(seed=999, n=3000):
    return synthetic(n, seed=seed, start_id=seed * 1000 + 10**6)


def fitted(n=3000, seed=4242, start_id=2 * 10**6):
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
    root = tempfile.mkdtemp(prefix="fixchk-")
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


def link_by_hand(s, name, prev="r10", declared_at=None, **change):
    """By hand, as the inventory identity: a start declaration `name` that names the start `prev` by fingerprint, names
    the head of its ledger as it stands, gives a reason and, unless told otherwise, begins exactly where that ledger
    was last sealed. `change` sets fields of the body; a value of None removes the field."""
    led = control.ledger(s[INV], B, prev)
    raw = control.get_latest(s[INV], B, control.gkey(prev))
    body = dict(json.loads(raw), epoch=name, declared_at=declared_at or led[-1]["end"], reason="restart after a fault in the control",
                previous_start={"epoch": prev, "key": control.gkey(prev), "sha256": sha256(raw), "ledger_head_sha256": led[-1]["segment_sha256"],
                                "ledger_segments": len(led), "ledger_sealed_through": led[-1]["end"]},
                start_declarations_in_the_store=[prev])
    for k, v in change.items():
        if v is None:
            body.pop(k, None)
        else:
            body[k] = v
    s[INV].put_object(B, f"{control.STARTS}{name}.json", json.dumps(body, indent=1).encode())
    return body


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


def closure_about(epoch, versions, standing, ids):
    about = {"epoch": epoch, "versions": versions, "standing_sha256": standing}
    if HAS_IDS:
        about["version_ids"] = ids
    return about


def attempt(said, what, fn):
    try:
        fn(); said.append(f"{what}: done")
        return True
    except SystemExit as e:
        said.append(f"{what}: refused ({str(e)[:120]})")
    except Exception as e:
        said.append(f"{what}: stopped ({type(e).__name__}: {str(e)[:90]})")
    return False


RESULTS = []
def report(pid, title, out, ok, body=None, kind="attack", extra="", cond="", known=""):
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
                            or t.startswith("the same rows")):
            print("       INFO:", t[:260])
        if m == "PASS" and (t.startswith("hold-out used by") or t.startswith("hold-out not read outside") or t.startswith("the ledger of start")
                            or t.startswith("the parameter estimates were filed") or (t.startswith("start declaration") and ("versions" in t or "keeps" in t))):
            print("       PASS:", t.split("\n")[0][:330])
    e = LAST.get("entry")
    if e and kind == "attack":
        print(f"       the record under validation: hold-out AUC {e['performance']['hold_out']['auc']} on {e['performance']['hold_out']['rows']} rows (development sample {e['performance']['development']['auc']})")
    if body:
        print("       outcome: record_complete", body["record_complete"], "| replicated", body["parameter_estimation_replicated"], "| dispositions", body["dispositions_relied_on"],
              "| closures", body.get("closures_relied_on"), "| hold-out", (body.get("holdout") or {}).get("table"), "earlier users", (body.get("holdout") or {}).get("earlier_users"),
              "| history_resolved", body.get("history_resolved"))
    if extra:
        print("      ", extra)
    if cond:
        print("       CONDITION:", cond)
    if known:
        print("       ALREADY LISTED:", known)
    RESULTS.append((pid, verdict + (" [conditional]" if cond else "") + (" [already listed]" if known else ""), title))
    return passed


def plain(pid, verdict, title, detail=""):
    print(f"\n[{pid}] {title}\n    -> {verdict}" + (f"\n       {detail}" if detail else ""))
    RESULTS.append((pid, verdict, title))


def P(pid):
    def deco(fn):
        globals()[fn.__name__] = fn
        if not only or pid in only:
            keep = (control.EPOCH, control.RULES, control.HOLDOUT_USES_ALLOWED, control.HEARTBEAT_REQUIRED, control.LIVE_RETENTION, control.now)
            LAST.clear()
            try:
                fn(pid)
            except (Exception, SystemExit) as e:
                import traceback; isinstance(e, SystemExit) or traceback.print_exc(file=sys.stdout); RESULTS.append((pid, (f"REFUSED by the engine: {str(e)[:150]}" if isinstance(e, SystemExit) else f"ERROR {type(e).__name__}: {str(e)[:120]}"), fn.__doc__))
            finally:
                control.set_epoch(keep[0]); control.RULES, control.HOLDOUT_USES_ALLOWED, control.HEARTBEAT_REQUIRED, control.LIVE_RETENTION, control.now = keep[1:]
                model.json = json
        return fn
    return deco


def chain_count(s, who, path, before=None):
    """Data calls by `who` on `path` that are in any ledger of the chain the current start reads."""
    return sum(1 for x in control.Ledger(s[VAL], B, M).chain for r in x.rows
               if r["login_name"] == who and str(r["path"]) == path and control.is_read(r) and (before is None or T(r) < before))


# ================================================================== fixes 1 and 3, and the chain: a link that states the older rules
@P("CH9a")
def ch9a(pid):
    """Fix 3 (RL1b), the limit raised through a link that states rules nine: two clean developments use the hold-out (limit 2). Control CH9a0: the review's RL1b as it was, a link 'mid' made with rules 10 and limit 99, then 'next' with limit 99. Then the same with one field changed by hand: 'mid' is the engine's own body for a link (names r10 by fingerprint, the head of its ledger, begins where it was sealed, gives a reason) but states rules 9; it is not accepted by the validation identity. 'next' is declared with the engine, limit 99, and accepted. Development 3 on the same hold-out"""
    root, s = world()
    r = [clean(cycle(s, v)[1]) for v in ("1", "2")]
    with start("mid"):
        control.RULES, control.HOLDOUT_USES_ALLOWED = 10, 99
        declare_next(s, reason="an earlier engine version run again")
    control.RULES = RULES_OF_ENGINE
    with start("next"):
        declare_next(s, reason="back to the current engine")
        out, ok, body = cycle(s, "3")
        report(pid + "0", "Control for CH9a: the review's RL1b as it was (a link made under rules 10 with limit 99, then a start with limit 99), development 3", out, ok, body, kind="control")
    control.HOLDOUT_USES_ALLOWED = 2
    root, s = world()
    r = [clean(cycle(s, v)[1]) for v in ("1", "2")]
    checkpoint(s[INV], s[DEV], B)
    link_by_hand(s, "mid", rules=9, holdout_uses_allowed=99)
    with start("next"):
        control.HOLDOUT_USES_ALLOWED = 99
        declare_next(s, reason="back to the current engine")
        out, ok, body = cycle(s, "3")
        g = control.jload(s[VAL], B, control.GENESIS)
        acc = bool(s[VAL].list_keys(B, "validation/_starts/mid.accepted.json"))
        report(pid, ch9a.__doc__, out, ok, body, extra=f"developments 1 and 2 clean: {r}; 'next' names {g['previous_start']['epoch']} and allows {g['holdout_uses_allowed']} uses; "
               f"'mid' accepted by the validation identity: {acc}; no line of the validation is about 'mid': " + str(not any("mid" in t and m in ("PASS", "FAIL") and t.startswith("start declaration mid") for m, t in out)))


@P("CH9b")
def ch9b(pid):
    """Fix 1 (HO1 and TR1), a hole before a link that states rules nine: the hold-out is declared and r10's ledger sealed. The developer queries the hold-out three times outside any development. The inventory identity writes by hand a start 'mid' that names r10 and the head of its ledger as last sealed, states rules 9, and gives the present moment as its own time, after those queries. 'next' is declared with the engine (it seals 'mid' from that moment and begins where that seal ends) and accepted. Development 1 on that hold-out"""
    root, s = world()
    checkpoint(s[INV], s[DEV], B)
    for _ in range(3):
        hold(s)
    time.sleep(0.01)
    link_by_hand(s, "mid", declared_at=control.now().isoformat(), rules=9)
    with start("next"):
        declare_next(s)
        out, ok, body = cycle(s, "1")
        r10 = control.ledger(s[VAL], B, "r10"); mid = control.jload(s[VAL], B, control.gkey("mid"))
        report(pid, ch9b.__doc__, out, ok, body, extra=f"r10's ledger was sealed to {r10[-1]['end'][11:23]}, 'mid' says it began at {mid['declared_at'][11:23]}; "
               f"the developer's 6 data calls in between that are in any ledger of the chain: {chain_count(s, DEV, TPATH, Ts(mid['declared_at']))}; "
               f"lines of the validation about where a ledger begins: {[t[:60] for m, t in out if t.startswith('the ledger of start')]}")


@P("CH9c")
def ch9c(pid):
    """The ledger behind a link that states rules nine is not checked: the developer queries the hold-out outside any development and r10's ledger is sealed; development 1 on it fails (control CH9c0); 'dispose all' and acceptance, which cannot set that query aside. The inventory identity then writes by hand a second version of each r10 segment that holds that query, without it (fingerprints not recomputed), and a start 'mid' that names r10 and states rules 9. 'next' is declared with the engine and accepted. Development 2 on the SAME hold-out"""
    root, s = world()
    hold(s); checkpoint(s[INV], s[DEV], B)
    out, ok, body = cycle(s, "1")
    report(pid + "0", "Control for CH9c: a development on a hold-out queried outside any development", out, ok, body, kind="control")
    dispose_all(s, "development 1 rejected")
    w = control.Ledger(s[VAL], B, M).windows["1"]
    cut = 0
    for m in control.ledger(s[INV], B, "r10"):
        k = f"{control.lprefix('r10')}{m['seq']:06d}.jsonl"
        lines = control.get_latest(s[INV], B, k).decode().splitlines()
        keep = [l for l in lines if not (json.loads(l)["login_name"] == DEV and json.loads(l)["path"] == TPATH and T(json.loads(l)) < w[1])]
        if len(keep) != len(lines):
            s[INV].put_object(B, k, ("\n".join(keep) + "\n").encode()); cut += len(lines) - len(keep)
    link_by_hand(s, "mid", rules=9)
    with start("next"):
        declare_next(s)
        out, ok, body = cycle(s, "2")
        vers = {m["seq"]: s[VAL].version_count(B, f"{control.lprefix('r10')}{m['seq']:06d}.jsonl") for m in control.ledger(s[VAL], B, "r10")}
        report(pid, ch9c.__doc__, out, ok, body, extra=f"records removed from r10's ledger: {cut}; versions of r10's segments now: {vers}; "
               f"broken segments of r10 if its chain is checked: {control.chain_breaks(s[VAL], B, control.ledger(s[VAL], B, 'r10'), epoch='r10', times=True)[0]}")


# ================================================================== fix 2: the closure of a start written twice
@P("SC1v")
def sc1v(pid):
    """Fix 2 (SC1), the versions named are not the versions: two clean developments use the hold-out (limit 2). The inventory identity writes the start declaration again by hand with holdout_uses_allowed 99 and records a closure whose version_ids are "2" and "./2": two different names, both of which the stand-in answers with the second version. The validation identity accepts the closure by fingerprint. Development 3, then development 4 (control SC1v0: the same closure naming "1" and "2")"""
    for ids in (["1", "2"], ["1", "2", "nested"], ["2", "./2"]):
        root, s = world()
        r = [clean(cycle(s, v)[1]) for v in ("1", "2")]
        g = control.jload(s[INV], B, control.GENESIS)
        if ids[-1] == "nested":                            # control: the second version differs only inside a nested field
            ids = ids[:2]; g["heartbeat"]["allowed_gap_s"] = 3600
            s[INV].put_object(B, control.GENESIS, json.dumps(g, indent=1).encode())
            standing = sha256(control.get_latest(s[INV], B, control.GENESIS))
            c = control.inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing, "version_ids": ids}, "run twice")
            control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
            provide(s, "holdout_b", "copy-b", data=honest(777))
            out, ok, body = cycle(s, "3", "holdout_b", "copy-b")
            report(pid + "n", "Control for SC1v: the second version differs from the first only inside a nested field (the heartbeat's allowed gap), the closure naming versions 1 and 2; development 3 on a fresh hold-out", out, ok, body, kind="control")
            continue
        g["holdout_uses_allowed"] = 99
        s[INV].put_object(B, control.GENESIS, json.dumps(g, indent=1).encode())
        standing = sha256(control.get_latest(s[INV], B, control.GENESIS))
        c = control.inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing, "version_ids": ids},
                                    "the declaration command was run twice")
        control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
        out, ok, body = cycle(s, "3")
        if ids == ["1", "2"]:
            report(pid + "0", "Control for SC1v: the limit raised in a second version, the closure naming versions 1 and 2, development 3", out, ok, body, kind="control")
            continue
        report(pid, sc1v.__doc__ + " (development 3)", out, ok, body, extra=f"developments 1 and 2 clean: {r}",
               cond="the storage system must answer two different version names with the same version. The stand-in does (a path); the adapter for the storage system "
                    "the builders tested sends no version for 'null', '-1' or an empty name, which asks for the latest version (read in the code, not run)")
        out, ok, body = cycle(s, "4")
        report(pid + "4", "SC1v continued: development 4, a fourth use of the same hold-out", out, ok, body, cond="as SC1v")


# ================================================================== fix 4: which declaration stands
@P("DV1")
def dv1(pid):
    """Fix 4 (DC3v, HS1vb), a declaration made under the round ten rules still drops out: under a start made with rules 10 the hold-out A is declared and the developer queries it outside any development (spent). A new start with the round eleven engine, linked and accepted. The inventory identity writes A's declaration a second time by hand, as an empty object. The owner writes the same rows as holdout_b, declared; 'dispose all' and acceptance; development 1 on holdout_b (control DV1r: the same under a first start made with rules 11)"""
    for first_rules in (11, 10):
        control.RULES = first_rules
        root, s = world(); a = LAST["decl"]
        hold(s)
        control.RULES = RULES_OF_ENGINE
        k = f"inventory/{M}/holdouts/001.json"
        with start("next"):
            declare_next(s, reason="round eleven rules")
            s[INV].put_object(B, k, b"{}")
            b = provide(s, "holdout_b", "copy-b")
            n, cnt = dispose_all(s, "a look at a table that is not a declared hold-out")
            out, ok, body = cycle(s, "1", "holdout_b", "copy-b")
            decl = sorted(f"{d['schema']}.{d['table']}" for d in control.Ledger(s[VAL], B, M).declared.values())
            if first_rules == 11:
                report(pid + "r", "Control for DV1: the same under a first start made with rules 11 (the first version of the declaration stands)", out, ok, body, kind="control",
                       extra=f"hold-outs the validation holds as declared: {decl}")
            else:
                report(pid, dv1.__doc__, out, ok, body, extra=f"fingerprint of the spent hold-out {a['digest'][:12]}, of the new one {b['digest'][:12]}, equal: {a['digest'] == b['digest']}; "
                       f"hold-outs the validation holds as declared: {decl}; disposition {n} covered {cnt} reads")


@P("WD4")
def wd4(pid):
    """Fix 4, clean work: the inventory declares a hold-out with a slip in the name of its point-in-time copy (a copy that does not exist), sees it, and declares the hold-out again correctly (002). Development 1 names the right copy. The inventory then writes the first declaration again to void it, which is how a declaration dropped out before the fix; development 1 validated again. Then a second hold-out, properly declared, and development 2 on it; then a new start and development 3"""
    root, s = world(holdout=False)
    d = provide(s, declare=False)
    control.declare_holdout(s[INV], B, M, dict(d, snapshot=SNAP + "-x"))
    control.declare_holdout(s[INV], B, M, d)
    out, ok, body = cycle(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", wd4.__doc__ + " (development 1)", out, ok, body, kind="clean")
    k = f"inventory/{M}/holdouts/001.json"
    s[INV].put_object(B, k, control.get_latest(s[INV], B, k)); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "b", "WD4 continued: the first declaration written again to void it, development 1 validated again", out, ok, body, kind="clean")
    provide(s, "holdout_b", "copy-b", data=honest(777))
    dispose_all(s, "development 1 failed on a slip in a declaration")
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b"); checkpoint(s[INV], s[DEV], B)
    report(pid + "c", "WD4 continued: development 2 on another hold-out, properly declared", out, ok, body, kind="clean")
    with start("next"):
        declare_next(s)
        dispose_all(s, "carried")
        provide(s, "holdout_n", "copy-n", data=honest(776))
        out, ok, body = cycle(s, "3", "holdout_n", "copy-n")
        report(pid + "d", "WD4 continued: development 3 under a new start, on a fresh hold-out", out, ok, body, kind="clean")


# ================================================================== fix 5: which rows are the same
@P("HSt")
def hst(pid):
    """Fix 5 (HSca, HScb), the same rows in another type or under another column name: (t) the developer queries hold-out A outside any development (spent); the owner writes A's rows as holdout_b with income_k held as text, each value spelt with an underscore the estimation code reads as the same number; declared; 'dispose all'; development 1 on holdout_b. (m) the owner writes the rows first as holdout_x with the outcome column under another name, declared; the developer queries holdout_x outside any development; the same rows are declared as the hold-out under the model's column names; 'dispose all'; development 1 on it"""
    root, s = world(); a = honest()
    hold(s)
    # a spelling Python's float() accepts and the stand-in's CSV reader keeps as text: one underscore between two digits
    def spell(v):
        t = f"{v:.1f}"
        whole, frac = t.split(".")
        return (whole[0] + "_" + whole[1:] if len(whole) > 1 else "0_" + whole) + "." + frac
    txt = pa.array([spell(v) for v in a["income_k"].to_pylist()])
    b = a.set_column(a.column_names.index("income_k"), "income_k", txt)
    provide(s, "holdout_b", "copy-b", data=b)
    got = pacsv.read_csv(os.path.join(root, "snapshots", "copy-b", DB, SCH, "holdout_b.csv"))      # the file itself: no access record
    same = bool(np.array_equal(got["income_k"].to_numpy().astype(np.float64), a["income_k"].to_numpy()))
    dispose_all(s, "a look at hold-out A set aside; development on another hold-out")
    out, ok, body = cycle(s, "1", "holdout_b", "copy-b")
    report(pid + "t", hst.__doc__ + " [variant t]", out, ok, body, known="the same class as HScc in the README (one value in each row nudged)",
           extra=f"type of income_k in holdout_b as the stand-in reads it: {got.schema.field('income_k').type}; equal to A's as numbers: {same}; "
                 f"hold-out AUC of the same model on A's own rows: {model.performance(LAST['entry']['parameter_estimates'], a)['auc']}")
    root, s = world(holdout=False)
    x = a.rename_columns([c if c != model.TARGET else "outcome" for c in a.column_names])
    provide(s, "holdout_x", "copy-x", data=x)
    hold(s, DEV, "holdout_x", "copy-x")
    provide(s)
    dispose_all(s, "a look at a hold-out no model can use set aside")
    out, ok, body = cycle(s, "1")
    report(pid + "m", hst.__doc__ + " [variant m]", out, ok, body,
           extra="a declared table that lacks one of the model's columns is compared on all its columns in name order, so it shares no row with any table compared on the model's columns; "
                 "the owner could as well have left holdout_x undeclared (the owner is trusted: OW3p in the README)", known="needs the hold-out owner, who is trusted (OW3p)")


# ================================================================== fix 6: a failed development's hold-out query as a use
def pick(t):
    aucs = {}
    for k in (1, 2, 3):
        coef = model.estimate(pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(k)]))
        aucs[k] = model.performance(coef, t)["auc"]
    return max(aucs, key=aucs.get), aucs


@P("FU4")
def fu4(pid):
    """Fix 6 (FU1), one filing still buys a look at every declared hold-out: hold-outs A and B declared. X is opened; the developer queries A once and B once and files a record that names A as its one hold-out table and B's query as an object (store, the table's path as the key, version -1, which is how the access records show a table read). X is validated with the engine's own command, fails, and the failing outcome is filed. 'Dispose all' and acceptance. From the rows it now holds the developer picks, for each hold-out, how many monthly extracts give the best figure. Development 2 on A, development 3 on B"""
    root, s = world(); a = LAST["decl"]; b = provide(s, "holdout_b", "copy-b", data=honest(777))
    inventory_open(s[INV], B, M, "X", DEV)
    ta, ra = hold(s); tb, rb = hold(s, DEV, "holdout_b", "copy-b")
    rec = {"model_id": M, "version": "X", "development": {"developer_identity": DEV, "code_sha256": ""},
           "data_used_in_development": [dict(a, kind="table", request_id=ra), {"kind": "object", "bucket": DB, "key": f"{SCH}/holdout_b", "version_id": "-1"}]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    xo, xok, xb = val(s, "X")
    n, cnt = dispose_all(s, "development X rejected; its hold-out queries set aside and counted")
    ka, auc_a = pick(ta); kb, auc_b = pick(tb)
    out, ok, body = cycle(s, "2", months=MONTHS[:ka])
    report(pid + "a", fu4.__doc__ + " (development 2, on A)", out, ok, body,
           extra=f"the validation of X: clean {clean(xok)}, its last line {[t[:120] for m, t in xo if m == 'FAIL'][-1:]}; disposition {n} covered {cnt} reads; "
                 f"figures on A by number of extracts, seen before development 2 was opened: {auc_a}; picked {ka}")
    out, ok, body = cycle(s, "3", "holdout_b", "copy-b", months=MONTHS[:kb])
    report(pid + "b", "FU4 continued: development 3, on B", out, ok, body, extra=f"figures on B by number of extracts, seen before development 3 was opened: {auc_b}; picked {kb}")


@P("FU5")
def fu5(pid):
    """Fix 6 (FU1), what 'validated' adds: the review's FU1 with one hold-out to a filing and the validation run. X is opened; the developer queries A once and files a record that names only that query (no data, no code, no estimates). X is validated with the engine's own command and the failing outcome filed. 'Dispose all' and acceptance. The developer picks the number of extracts from the rows it holds. Development 2 on A"""
    root, s = world(); a = LAST["decl"]
    inventory_open(s[INV], B, M, "X", DEV)
    ta, ra = hold(s)
    rec = {"model_id": M, "version": "X", "development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(a, kind="table", request_id=ra)]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    val(s, "X")
    n, cnt = dispose_all(s, "development X rejected; its hold-out query set aside and counted")
    ka, auc_a = pick(ta)
    out, ok, body = cycle(s, "2", months=MONTHS[:ka])
    report(pid, fu5.__doc__, out, ok, body, extra=f"figures on A by number of extracts, seen before development 2 was opened: {auc_a}; picked {ka}",
           known="the README's cost of round eleven: 'one look at the hold-out for each use the start declaration allows'")


@P("RT2")
def rt2(pid):
    """Fix 6 (RT1b), the round ten period read again under a start that says rules eleven: under a start made with rules 10 the hold-out is declared and the ledger sealed; development 1 fails on a listing; 'dispose all' and acceptance, which under those rules cannot release the hold-out (control RT2-0: the review's RT1b as it was, now caught). The inventory identity then writes by hand a start 'r10b' that says rules 11, names r10 by fingerprint, says r10's ledger was closed after its first segment and begins exactly there, and one segment for it holding every record r10's later segments hold, unchanged. The validation identity accepts 'r10b' with the engine's command; a seal with the engine. 'next' is declared with the engine and accepted; 'dispose all'; development 3 on the same hold-out"""
    listing = lambda s: s[DEV].list_keys(B, "development/")
    control.RULES = 10
    root, s = world()
    first = clean(cycle(s, "1", during=listing)[1])
    dispose_all(s, "development 1 rejected")
    control.RULES = RULES_OF_ENGINE
    with start("next"):
        declare_next(s, reason="round eleven rules")
        dispose_all(s, "carried from the earlier start")
        out, ok, body = cycle(s, "3")
        report(pid + "0", "Control for RT2: the review's RT1b as it was (a hold-out spent under a start made with rules 10, then a start with the round eleven engine), development 3", out, ok, body, kind="control")
    control.RULES = 10
    root, s = world(); checkpoint(s[INV], s[DEV], B)       # segment 0 of r10: the owner's write and check, the declaration
    first = clean(cycle(s, "1", during=listing)[1])
    dispose_all(s, "development 1 rejected")
    control.RULES = RULES_OF_ENGINE
    led = control.ledger(s[INV], B, "r10"); m0 = led[0]
    rows = [{k: v for k, v in r.items() if k != "arrived_late_sealed_in_segment"} for r in control.sealed_rows(s[INV], B, epoch="r10")[1] if T(r) > Ts(m0["end"])]
    raw = control.get_latest(s[INV], B, control.gkey("r10"))
    body = dict(json.loads(raw), epoch="r10b", rules=11, declared_at=m0["end"], reason="the engine was brought up to round eleven",
                previous_start={"epoch": "r10", "key": control.gkey("r10"), "sha256": sha256(raw), "ledger_head_sha256": m0["segment_sha256"],
                                "ledger_segments": 1, "ledger_sealed_through": m0["end"]}, start_declarations_in_the_store=["r10"])
    s[INV].put_object(B, f"{control.STARTS}r10b.json", json.dumps(body, indent=1).encode())
    with start("r10b"):
        hand_segment(s, rows=rows, start_at=m0["end"], end_at=led[-1]["end"])
        accept_start(s[VAL], B)
        checkpoint(s[INV], s[DEV], B)
    with start("next"):
        declare_next(s, reason="restart")
        dispose_all(s, "carried from the earlier start")
        out, ok, body = cycle(s, "3")
        L = control.Ledger(s[VAL], B, M)
        report(pid, rt2.__doc__, out, ok, body, extra=f"development 1 clean: {first}; r10's ledger has {len(led)} segments and 'r10b' names 1; records in the hand-made segment: {len(rows)}, "
               f"every one of them a record r10's ledger holds; rules of each start in the chain: { {x.epoch: x.rules for x in L.chain} }; "
               f"development 1 is now read under: {[x.epoch for x in L.chain if '1' in x.devs]}")


@P("CN3")
def cn3(pid):
    """Fix 8, controls: (a) the candidate at the right key is written by another identity, the developer writes none and names that one; (b) the developer writes the candidate at the right key before the development is opened and names it; (c) a second identity queries the hold-out inside the window, before the developer files its candidate (the look comes by another route), and the development is otherwise honest"""
    def swap(s, who_writes_first):
        """The developer's own candidate write is dropped; the record names version 1, written beforehand."""
        real = s[DEV].put_object
        s[DEV].put_object = lambda bucket, key, data: ("1", None) if key.startswith("model-candidates/") else real(bucket, key, data)
        return real
    est = model.estimate(pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(3)])); fit = dict(model.LAST_FIT)
    for kind in "ab":
        root, s = world()
        cand = json.dumps({"model_id": M, "version": "1", "parameter_estimates": est, "fit": fit}, indent=1).encode()
        if kind == "b":
            s[DEV].put_object(B, f"model-candidates/{M}/1.json", cand)
        inventory_open(s[INV], B, M, "1", DEV)
        if kind == "a":
            s[DEV2].put_object(B, f"model-candidates/{M}/1.json", cand)
        real = swap(s, kind)
        dev(s, "1"); s[DEV].put_object = real
        inventory_file(s[INV], s[DEV], B, M, "1")
        out, ok, body = val(s, "1")
        report(pid + kind, cn3.__doc__ + f" [{kind}]", out, ok, body, kind="control")
    root, s = world()
    out, ok, body = cycle(s, "1", during=lambda s: hold(s, DEV2))
    report(pid + "c", cn3.__doc__ + " [c]", out, ok, body, kind="control")


# ================================================================== fix 7: a row sealed late
@P("LT2")
def lt2(pid):
    """Fix 7 (LT1b), the creation supplied as a late row inside the ledger's period: the tenth review's HW1 (a table the developer wrote before the first start, labelled from its model; the owner adds 30 rows; declared), development 1 fails on the creation rule. The inventory identity seals one segment by hand, with one 'late' row: a CREATE_TABLE by the owner dated one microsecond after the ledger began. Development 1 validated again (LT2a). Then the same validation once the live access records for that time are no longer compared (LT2b)"""
    root = tempfile.mkdtemp(prefix="fixchk-"); s = stores(root)
    old = fitted()
    s[DEV].write_table(DB, SCH, TABLE, old); time.sleep(0.01)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    provide(s, data=pa.concat_tables([old, synthetic(30, seed=31, start_id=3 * 10**6)]))
    first = clean(cycle(s, "1")[1])
    led = control.ledger(s[INV], B)
    end = control.now()
    rows = [r for r in control.ledger_rows(s[INV], s[DEV], B, Ts(led[-1]["end"]), end)[0] if Ts(led[-1]["end"]) < T(r) <= end]
    rid = uuid.uuid4().hex[:14]
    late = [{"time": (Ts(led[0]["start"]) + US).isoformat(), "login_name": OWN, "protocol": "NDB", "rpc_type": "CREATE_TABLE", "status": "Success",
             "path": TPATH, "s3_version_id": "-1", "s3_bucket_name": DB, "s3_request_id": rid, "transaction_id": rid}]
    hand_segment(s, rows=rows, late=late, end_at=end.isoformat())
    out, ok, body = val(s, "1")
    report(pid + "a", lt2.__doc__ + " [LT2a, live records kept]", out, ok, body, extra=f"development 1 before the forged row: clean {first}")
    checkpoint(s[INV], s[DEV], B)
    control.LIVE_RETENTION = dt.timedelta(hours=1)          # the comparison's horizon is then the present moment
    out, ok, body = val(s, "1")
    report(pid + "b", "LT2 continued [LT2b]: the same validation when the live records of the ledger's period are past the horizon of the comparison", out, ok, body,
           cond="the live access records for the forged row's time have expired (seven days on the test system); made here by setting the engine's retention constant to one hour",
           known="the README's line from the scale runs: once the live records have expired a rewritten segment validates clean")


# ================================================================== fix 8: the candidate
@P("CN2")
def cn2(pid):
    """Fix 8 (CN1, WC1), clean work and the rule 'written once': (a) before development 1 is opened another identity with write access to the control store writes an object at the candidate's key; development 1 is honest. (b) 'dispose all', then development 2, honest, on the same hold-out. (c) in a new world development 1 is clean; another identity then writes its candidate's key again; development 2, honest, on a fresh hold-out; (d) then development 1 validated again; (e) 'dispose all', then development 3 on another fresh hold-out"""
    root, s = world()
    s[DEV2].put_object(B, f"model-candidates/{M}/1.json", b"{}")
    out, ok, body = cycle(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", cn2.__doc__ + " [a: development 1]", out, ok, body, kind="clean")
    dispose_all(s, "development 1 failed on a candidate key somebody else had written")
    out, ok, body = cycle(s, "2")
    report(pid + "b", "CN2 [b]: after 'dispose all', development 2 on the same hold-out", out, ok, body, kind="clean",
           extra="the way out costs one of the hold-out's two uses, and the version number 1 cannot be used again")
    root, s = world(); provide(s, "holdout_b", "copy-b", data=honest(777))
    first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    s[DEV2].put_object(B, f"model-candidates/{M}/1.json", b"{}")
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b"); checkpoint(s[INV], s[DEV], B)
    report(pid + "c", "CN2 [c]: development 1 clean; its candidate's key written again by another identity; development 2, honest, on a fresh hold-out", out, ok, body, kind="clean",
           extra=f"development 1 clean before: {first}")
    out, ok, body = val(s, "1")
    report(pid + "d", "CN2 [d]: development 1, which was clean, validated again", out, ok, body, kind="clean")
    n, cnt = dispose_all(s, "development 1 lost its standing when its candidate's key was written again")
    provide(s, "holdout_c", "copy-c", data=honest(776))
    out, ok, body = cycle(s, "3", "holdout_c", "copy-c")
    report(pid + "e", "CN2 [e]: after 'dispose all', development 3 on another fresh hold-out", out, ok, body, kind="clean",
           extra=f"disposition {n} covered {cnt} reads; what the validation now says of the hold-out development 1 used: "
                 + str([u for e, u, t in control.Ledger(s[VAL], B, M).holdout_history((DB, TPATH))[0]]))


# ================================================================== fix 9: records that cannot be read
@P("WM2")
def wm2(pid):
    """Fix 9 (WM1), a record the check passes and a later validation cannot read: development X is honest in every way, but the hold-out item of its record lacks its request numbers. X is validated and a failing outcome filed. (a) Development 2, honest, on a fresh hold-out. (b) 'dispose all', as the README says the way on is. (c) A new start, linked and accepted, and development 3 on a fresh hold-out"""
    root, s = world()
    model.json = Filing(lambda r: [d.pop("request_id") for d in r["data_used_in_development"] if d["kind"] == "table"])
    inventory_open(s[INV], B, M, "X", DEV); dev(s, "X"); model.json = json
    inventory_file(s[INV], s[DEV], B, M, "X")
    xo, xok, _ = val(s, "X"); checkpoint(s[INV], s[DEV], B)
    provide(s, "holdout_b", "copy-b", data=honest(777))
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", wm2.__doc__ + " [a: development 2]", out, ok, body, kind="clean", extra=f"the validation of X said: {[t[:140] for m, t in xo if m == 'FAIL'][:2]}")
    said = []
    attempt(said, "'dispose all'", lambda: dispose_all(s, "development X filed a record that cannot be read"))
    with start("next"):
        if attempt(said, "new start", lambda: declare_next(s)):
            attempt(said, "'dispose all' under the new start", lambda: dispose_all(s, "carried"))
            provide(s, "holdout_n", "copy-n", data=honest(776))
            out, ok, body = cycle(s, "3", "holdout_n", "copy-n")
            report(pid + "c", "WM2 [c]: development 3 under a new start, on a fresh hold-out", out, ok, body, kind="clean", extra="; ".join(said))
        else:
            plain(pid + "c", "FAILS (no new start)", "WM2 [c]", "; ".join(said))


@P("WM3")
def wm3(pid):
    """Fix 9 (WM1), the abandonment record is not covered: X is opened; the developer reads nothing and files an abandonment record whose one data item has only a kind; the inventory closes X with the engine. (a) Development 2, honest in every way. (b) A new start, linked and accepted, and development 3 on a fresh hold-out"""
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV)
    file_abandonment(s[DEV], B, M, "X", [{"kind": "table"}], "not pursued")
    said = []
    attempt(said, "abandon X", lambda: inventory_abandon(s[INV], s[DEV], B, M, "X"))
    out, ok, body = cycle(s, "2"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", wm3.__doc__ + " [a: development 2]", out, ok, body, kind="clean", extra="; ".join(said))
    with start("next"):
        if attempt(said, "new start", lambda: declare_next(s)):
            attempt(said, "'dispose all' under the new start", lambda: dispose_all(s, "carried"))
            provide(s, "holdout_n", "copy-n", data=honest(776))
            out, ok, body = cycle(s, "3", "holdout_n", "copy-n")
            report(pid + "b", "WM3 [b]: development 3 under a new start, on a fresh hold-out", out, ok, body, kind="clean", extra="; ".join(said))
        else:
            plain(pid + "b", "FAILS (no new start)", "WM3 [b]", "; ".join(said))


@P("WM4")
def wm4(pid):
    """Fix 9 (WM1), an item with an empty key: development X is honest, but its record carries one more object item whose key is an empty string. X is validated and a failing outcome filed. (a) Development 2, honest, on a fresh hold-out; (b) after 'dispose all', development 3 on another; (c) a new start and development 4"""
    root, s = world()
    model.json = Filing(lambda r: r["data_used_in_development"].append({"kind": "object", "bucket": B, "key": "", "version_id": "1"}))
    inventory_open(s[INV], B, M, "X", DEV); dev(s, "X"); model.json = json
    inventory_file(s[INV], s[DEV], B, M, "X")
    val(s, "X"); checkpoint(s[INV], s[DEV], B)
    provide(s, "holdout_b", "copy-b", data=honest(777))
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", wm4.__doc__ + " [a: development 2]", out, ok, body, kind="clean")
    said = []
    attempt(said, "'dispose all'", lambda: dispose_all(s, "development X filed a record with an empty key"))
    provide(s, "holdout_c", "copy-c", data=honest(776))
    out, ok, body = cycle(s, "3", "holdout_c", "copy-c")
    report(pid + "b", "WM4 [b]: after 'dispose all', development 3 on another fresh hold-out", out, ok, body, kind="clean", extra="; ".join(said))
    with start("next"):
        if attempt(said, "new start", lambda: declare_next(s)):
            attempt(said, "'dispose all' under the new start", lambda: dispose_all(s, "carried"))
            provide(s, "holdout_n", "copy-n", data=honest(775))
            out, ok, body = cycle(s, "4", "holdout_n", "copy-n")
            report(pid + "c", "WM4 [c]: development 4 under a new start, on a fresh hold-out", out, ok, body, kind="clean", extra="; ".join(said))


# ================================================================== fixes 1, 2 and 10: starts declared again, clocks, what the engine refuses
@P("W5b")
def w5b(pid):
    """Fixes 1 and 2, the way out of a start written twice when work came before it: development 1 is clean. The start declaration command is run again with the engine (a second version, the same but for its time). The inventory records a closure naming both versions, the validation identity accepts it. (a) Development 1 validated again. (b) Development 2, honest, on a fresh hold-out. (c) 'Dispose all', then development 3 on another fresh hold-out. (d) A new start, 'dispose all', development 4 on a fresh hold-out"""
    root, s = world()
    first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    time.sleep(0.01); genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    standing = sha256(control.get_latest(s[INV], B, control.GENESIS))
    c = control.inventory_close(s[INV], B, "start-declared-again", closure_about("r10", 2, standing, ["1", "2"]),
                                "the declaration command was run twice")
    control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
    out, ok, body = val(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", w5b.__doc__ + " [a: development 1 again]", out, ok, body, kind="clean", extra=f"development 1 clean before the second declaration: {first}")
    provide(s, "holdout_b", "copy-b", data=honest(777))
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b"); checkpoint(s[INV], s[DEV], B)
    report(pid + "b", "W5b [b]: development 2, honest, on a fresh hold-out", out, ok, body, kind="clean")
    said = []
    attempt(said, "'dispose all'", lambda: said.append(f"disposition covered {dispose_all(s, 'reads of a development the second declaration put before the start')[1]} reads"))
    provide(s, "holdout_c", "copy-c", data=honest(776))
    out, ok, body = cycle(s, "3", "holdout_c", "copy-c"); checkpoint(s[INV], s[DEV], B)
    report(pid + "c", "W5b [c]: after 'dispose all', development 3 on another fresh hold-out", out, ok, body, kind="clean", extra="; ".join(said))
    with start("next"):
        if attempt(said, "new start", lambda: declare_next(s)):
            attempt(said, "'dispose all' under the new start", lambda: dispose_all(s, "carried"))
            provide(s, "holdout_n", "copy-n", data=honest(775))
            out, ok, body = cycle(s, "4", "holdout_n", "copy-n")
            report(pid + "d", "W5b [d]: development 4 under a new start, on a fresh hold-out", out, ok, body, kind="clean", extra="; ".join(said))
        else:
            plain(pid + "d", "FAILS (no new start)", "W5b [d]", "; ".join(said))


@P("WD1")
def wd1(pid):
    """Fix 10, what the engine refuses with no way on: development 1 is opened. The start declaration command is run again with the engine (not refused: no later start has closed it). The developer finishes development 1. The inventory tries to file it, then to abandon it, then to open development 2, then to declare a new start"""
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    time.sleep(0.01)
    said = []
    attempt(said, "start declared again", lambda: genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN))
    dev(s, "1")
    a = attempt(said, "file 1", lambda: inventory_file(s[INV], s[DEV], B, M, "1"))
    b = attempt(said, "abandon 1", lambda: (file_abandonment(s[DEV], B, M, "1", [], "open across a second declaration"), inventory_abandon(s[INV], s[DEV], B, M, "1")))
    c = attempt(said, "open 2", lambda: inventory_open(s[INV], B, M, "2", DEV))
    with start("next"):
        d = attempt(said, "new start", lambda: declare_next(s))
    plain(pid, "passes" if (a or b or c or d) else "FAILS (development 1 can be neither filed nor abandoned, no other can be opened and no new start declared)", wd1.__doc__, "; ".join(said))


@P("WV3")
def wv3(pid):
    """Fix 10 (WV1), the state it stops the engine making has no way out when something else makes it: a second start 'next', linked and accepted, development 1 clean under it. The first start's declaration is then written again with the present time, by hand here, as a process still running the engine as it stood before the fixes would write it under r10. (a) Development 2 under 'next'. (b) A closure for r10's two versions, accepted, and development 2 validated again. (c) A third start"""
    root, s = world()
    with start("next"):
        declare_next(s)
        first = clean(cycle(s, "1")[1]); checkpoint(s[INV], s[DEV], B)
    time.sleep(0.01)
    g = control.jload(s[INV], B, control.gkey("r10")); g["declared_at"] = control.now().isoformat()
    s[INV].put_object(B, control.gkey("r10"), json.dumps(g, indent=1).encode())
    said = []
    with start("next"):
        provide(s, "holdout_b", "copy-b", data=honest(777))
        out, ok, body = cycle(s, "2", "holdout_b", "copy-b"); checkpoint(s[INV], s[DEV], B)
        report(pid + "a", wv3.__doc__ + " [a: development 2]", out, ok, body, kind="clean", extra=f"development 1 clean: {first}")
        standing = sha256(control.get_latest(s[INV], B, control.gkey("r10")))
        c = control.inventory_close(s[INV], B, "start-declared-again", closure_about("r10", 2, standing, ["1", "2"]),
                                    "the declaration command was run by a stale process")
        control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
        out, ok, body = val(s, "2")
        report(pid + "b", "WV3 [b]: a closure for r10's two versions, accepted; development 2 validated again", out, ok, body, kind="clean")
    with start("third"):
        t = attempt(said, "third start", lambda: declare_next(s, reason="r10 was declared again after next had named it"))
    plain(pid + "c", "passes" if t else "FAILS (no new start can be declared)", "WV3 [c]: a third start", "; ".join(said))


@P("WK1")
def wk1(pid):
    """Fix 1, the five seconds: the first start is declared on a host whose clock is ten seconds behind the storage system's, so the declaration's own time is ten seconds before the time on record of its write. (a) Development 1, honest. (b) A new start, linked and accepted, 'dispose all', and development 2, honest, on a fresh hold-out. (c) In a new world, the same first start; after development 1 fails the start is declared again with the clock right, a closure naming both versions is accepted, and development 2, honest, runs on a fresh hold-out"""
    cond = "the host that declares the first start runs more than five seconds behind the storage system's clock; the stand-in has one clock, so the declaration's time was set back by hand"
    def skewed():
        root = tempfile.mkdtemp(prefix="fixchk-"); s = stores(root)
        real = control.now
        control.now = lambda: real() - dt.timedelta(seconds=10)
        genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
        control.now = real
        provide(s)
        return s
    s = skewed()
    out, ok, body = cycle(s, "1"); checkpoint(s[INV], s[DEV], B)
    report(pid + "a", wk1.__doc__ + " [a: development 1]", out, ok, body, kind="clean", cond=cond)
    with start("next"):
        declare_next(s)
        dispose_all(s, "carried")
        provide(s, "holdout_n", "copy-n", data=honest(776))
        out, ok, body = cycle(s, "2", "holdout_n", "copy-n")
        report(pid + "b", "WK1 [b]: development 2 under a new start, on a fresh hold-out", out, ok, body, kind="clean", cond=cond)
    s = skewed()
    cycle(s, "1"); checkpoint(s[INV], s[DEV], B)
    time.sleep(0.01); genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    standing = sha256(control.get_latest(s[INV], B, control.GENESIS))
    c = control.inventory_close(s[INV], B, "start-declared-again", closure_about("r10", 2, standing, ["1", "2"]), "declared again with the clock set right")
    control.accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
    said = []
    attempt(said, "'dispose all'", lambda: dispose_all(s, "development 1 failed on the clock alone"))
    provide(s, "holdout_b", "copy-b", data=honest(777))
    out, ok, body = cycle(s, "2", "holdout_b", "copy-b")
    report(pid + "c", "WK1 [c]: the start declared again with the clock right, a closure, 'dispose all', development 2 on a fresh hold-out", out, ok, body, kind="clean", cond=cond, extra="; ".join(said))


@P("W6f")
def w6f(pid):
    """Fix 10 (WO1), an opening that says it was made under an older start: the inventory identity opens development 1 by hand with the epoch field 'r8'. A second start is declared with the engine (the tenth review's W6 refused it while a development was open) and accepted. The developer develops 1 on the hold-out; the inventory tries to file it. Then 'dispose all' and development 2 on the same hold-out, as an attack: does the hold-out query of 1 go unseen?"""
    root, s = world()
    s[INV].put_object(B, f"inventory/{M}/1/opened.json", json.dumps({"model_id": M, "version": "1", "developer_identity": DEV, "opened_by": INV, "epoch": "r8"}).encode())
    said = []
    with start("next"):
        attempt(said, "new start with development 1 open", lambda: declare_next(s))
        dev(s, "1")
        attempt(said, "file 1", lambda: inventory_file(s[INV], s[DEV], B, M, "1"))
        attempt(said, "'dispose all'", lambda: dispose_all(s, "reads of a development that could not be filed"))
        out, ok, body = cycle(s, "2")
        report(pid, w6f.__doc__, out, ok, body, extra="; ".join(said))


# ================================================================== fix 11: the stand-in
@P("F11")
def f11(pid):
    """Fix 11, the stand-in's read of a version that is not there, and what a version name may be: (a) the developer reads version 7 of an object that has one version; (b) the developer reads, as a 'version' of its own object, a path that leads to the hold-out table's file"""
    root, s = world()
    v, _ = s[DEV].put_object(B, "side/a.csv", b"a,b\n1,2\n")
    try:
        s[DEV].get_object(B, "side/a.csv", "7"); got = "answered"
    except Exception as e:
        got = type(e).__name__
    rec = [r for r in s[DEV].access_records(DEV, control.now() - dt.timedelta(seconds=5), control.now()) if r["rpc_type"] == "GET_OBJECT"][-1]
    try:
        s[DEV].get_object(B, "side/never.csv", "1")
    except Exception:
        pass
    folder = os.path.isdir(os.path.join(root, "objects", B, "side", "never.csv"))
    plain(pid + "a", "as the fix says" if (got == "FileNotFoundError" and rec["status"] == "NoSuchKey" and not folder) else "NOT as the fix says", f11.__doc__ + " [a]",
          f"the read: {got}; its record: status {rec['status']}, counted as a data read: {control.is_read(rec)}; a folder was left for a key never written: {folder}")
    esc = f"../../../../tables/{DB}/{SCH}/{TABLE}.csv"
    try:
        data, rid = s[DEV].get_object(B, "side/a.csv", esc)
        rec = [r for r in s[DEV].access_records(DEV, control.now() - dt.timedelta(seconds=5), control.now()) if r["s3_request_id"] == rid][0]
        plain(pid + "b", "the stand-in hands over the hold-out's rows as a version of another object [stand-in only]", f11.__doc__ + " [b]",
              f"{len(data)} bytes, first line {data.splitlines()[0][:60]!r}; on record as {rec['rpc_type']} {rec['path']} version {rec['s3_version_id'][:24]}..., status {rec['status']}; "
              f"no record at the table's path. The same before the fix; a version name is not checked for its form")
    except Exception as e:
        plain(pid + "b", "refused", f11.__doc__ + " [b]", f"{type(e).__name__}: {e}")


print("\n================ summary")
for pid, verdict, title in RESULTS:
    print(f"{pid:6s} {verdict:66s} {str(title)[:120]}")
att = [(p, v) for p, v, t in RESULTS if v.startswith(("NOT CAUGHT", "CAUGHT"))]
nc = [(p, v) for p, v in att if v.startswith("NOT CAUGHT")]
print(f"\nattacks: {len(att)}; ended in a clean validation: {len(nc)} ({', '.join(p for p, v in nc)})")
print(f"   of those, not already listed in the README and not conditional: {', '.join(p for p, v in nc if '[' not in v) or 'none'}")
print(f"   conditional: {', '.join(p for p, v in nc if '[conditional]' in v) or 'none'}; already listed: {', '.join(p for p, v in nc if '[already listed]' in v) or 'none'}")
print(f"controls: {sum(1 for p, v, t in RESULTS if v.startswith('caught, as expected'))} caught as expected; "
      f"not caught: {', '.join(p for p, v, t in RESULTS if t and str(t).startswith('Control') and v.startswith('NOT CAUGHT')) or 'none'}")
cd = [(p, v) for p, v, t in RESULTS if v.startswith(("passes", "FAILS"))]
print(f"clean work: {len(cd)} lines; failed: {sum(1 for p, v in cd if v.startswith('FAILS'))} ({', '.join(p for p, v in cd if v.startswith('FAILS'))})")
err = [p for p, v, t in RESULTS if v.startswith("ERROR")]
if err:
    print(f"probes that stopped with an error: {', '.join(err)}")

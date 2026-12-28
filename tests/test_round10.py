"""Round ten: the three High findings of the ninth review (N32, N33, N27), each as an attack the checks must catch."""
import json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import numpy as np, pyarrow as pa
import control, model
import test_round5 as t5
from control import accept_disposition, accept_start, checkpoint, genesis, inventory_dispose, inventory_file, inventory_open, validate
from model import develop, synthetic
from config import CFG
from test_round5 import B, DB, M, INV, DEV, VAL, OWN, HOLD, world, dev_cycle, check, failed, provide_holdout
from test_round9 import clean, side_read, refused

ROOTS = {B: "/" + B, DB: "/" + DB}
SPENT = "hold-out not read outside a development validated clean"
B_TAB, B_SNAP = "holdout_b", "holdout-b-copy"


def dispose_all(s, reason="set aside"):
    """What the builders' plan runs after a failed development: the inventory disposes everything unexplained,
    reads named only by a development that failed included, and the validation function accepts."""
    checkpoint(s[INV], s[DEV], B)
    L = control.Ledger(s[VAL], B, M)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M, L=L)
    if L.prior:
        bad = [r for r, a, e in L.prior.outstanding()] + bad
    bad = [r for r in bad if control.rowkey(r) not in L.disposed]
    d = inventory_dispose(s[INV], B, M, bad, reason)
    accept_disposition(s[VAL], B, M, d["disposition"])
    return d["disposition"], len(bad)


def cycle_on(s, version, table, snapshot, **kw):
    """One development on a named hold-out."""
    inventory_open(s[INV], B, M, version, DEV)
    if kw.get("during"):
        kw["during"](s)
    develop(s[DEV], dict(CFG, version=version, rows_per_month=3000, table=table, snapshot=snapshot))
    inventory_file(s[INV], s[DEV], B, M, version)
    return check(s, version) if kw.get("validate_it", True) is False else _validate(s, version)


def _validate(s, version):
    control.open_session(s[INV], B, M, version)
    out, ok, _ = validate(s[VAL], s[DEV], B, M, version, try_alter=False)
    control.file_outcome(s[VAL], B, M, version, ok)
    checkpoint(s[INV], s[DEV], B)
    return out, ok


class new_start:
    """A second start declaration in the same stores, as the builders made twice on the test system."""
    def __init__(self, name="next"):
        self.name = name
    def __enter__(self):
        self.keep = control.EPOCH
        control.set_epoch(self.name)
    def __exit__(self, *a):
        control.set_epoch(self.keep)


def declare_next(s, reason="heartbeat process restarted", accept=True):
    time.sleep(0.01)
    g = genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason=reason, holdout_owner=OWN)
    if accept:
        accept_start(s[VAL], B)
    return g


# ------------------------------------------------------------------ N32: a hold-out read outside a clean development
def test_holdout_read_filed_and_disposed_spends_the_holdout():              # ninth review, DS1
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV)
    rids = ",".join(HOLD(DEV)(s)[1] for _ in range(3))
    rec = {"development": {"developer_identity": DEV, "code_sha256": ""},
           "data_used_in_development": [{"kind": "table", "bucket": DB, "schema": CFG["schema"], "table": CFG["table"], "request_id": rids}]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    n, k = dispose_all(s, "development X rejected; its named reads stay on record")
    assert k == 6, k
    out, ok = dev_cycle(s, "1")
    assert not clean(ok) and failed(out, SPENT) and "6 such data calls" in str(out), out


def test_failed_development_spends_its_holdout():                            # as on the test system, dispositions 2 to 5
    root, s = world()
    out, ok = dev_cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/"))
    assert failed(out, "no object listings"), out
    out, ok = dev_cycle(s, "2")                                               # nothing disposed: the hold-out is spent
    assert not clean(ok) and failed(out, SPENT) and "NOT VALIDATED 1" in str(out), out


def test_a_fresh_holdout_is_the_way_on():
    root, s = world()
    dev_cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/"))
    provide_holdout(s, B_TAB, B_SNAP, seed=998)
    n, k = dispose_all(s, "development 1 rejected; hold-out spent, a fresh one declared")
    out, ok = cycle_on(s, "2", B_TAB, B_SNAP)
    assert clean(ok) and ok["dispositions_relied_on"] == [n] and ok["holdout"]["table"].endswith(B_TAB), out
    # Round eleven: development 1's own hold-out query was disposed with the rest, so it counts as one use of
    # the first hold-out and no longer spends it (tests/test_round11.py has the rule and its limits).
    out, ok = dev_cycle(s, "3")
    assert clean(ok) and ok["holdout"]["earlier_users"] == ["1, failed, its hold-out query disposed"], out


def test_validation_identity_cannot_accept_the_disposition_of_its_own_read():   # ninth review, DS4
    root, s = world()
    side_read(s, VAL); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    assert {r["login_name"] for r in bad} == {VAL}
    inventory_dispose(s[INV], B, M, bad, "validator opened the bureau extract"); accept_disposition(s[VAL], B, M, 1)
    out, ok = dev_cycle(s, "1")
    assert not clean(ok) and failed(out, "unattributed and not disposed"), out


def test_holdout_may_be_used_only_as_often_as_the_start_allows():
    keep = control.HOLDOUT_USES_ALLOWED
    try:
        control.HOLDOUT_USES_ALLOWED = 2
        root, s = world()
        assert clean(dev_cycle(s, "1")[1]) and clean(dev_cycle(s, "2")[1])
        out, ok = dev_cycle(s, "3")
        assert not clean(ok) and failed(out, "hold-out used by 2 earlier development(s) validated clean") and "allows 2" in str(out), out
    finally:
        control.HOLDOUT_USES_ALLOWED = keep


def test_owner_read_after_the_declaration_spends_the_holdout():
    root, s = world()
    HOLD(OWN)(s)
    out, ok = dev_cycle(s, "1")
    assert failed(out, SPENT) and OWN in str(out), out


# ------------------------------------------------------------------ N27: who wrote the hold-out
def test_developer_rewrites_the_live_holdout():                              # ninth review, HO1
    root, s = world()
    def rewrite(s):
        sample = pa.concat_tables([synthetic(3000, seed=100 + i, start_id=i * 3000) for i in range(3)])
        coef = model.estimate(sample)
        new = synthetic(3000, seed=4242, start_id=2 * 10**6)
        X = np.column_stack([new[c].to_numpy().astype(float) for c in model.FEATURES])
        score = coef["intercept"] + X @ np.array([coef[c] for c in model.FEATURES])
        new = new.set_column(new.column_names.index(model.TARGET), model.TARGET, pa.array((score > np.quantile(score, 0.81)).astype(np.int8)))
        s[DEV].write_table(DB, CFG["schema"], CFG["table"], new)
    out, ok = cycle_on(s, "1", CFG["table"], None, during=rewrite)
    assert not clean(ok) and failed(out, "record names a hold-out the inventory declared") and failed(out, "written on record only by the hold-out owner"), out
    assert "INSERT_ROWS by " + DEV in str(out), out


def test_developer_writes_the_holdout_and_names_the_copy():
    root, s = world()
    out, ok = dev_cycle(s, "1", during=lambda s: s[DEV].write_table(DB, CFG["schema"], CFG["table"], synthetic(3000, seed=7, start_id=5 * 10**6)))
    assert failed(out, "written on record only by the hold-out owner") and failed(out, "live hold-out table equals its point-in-time copy"), out


def test_holdout_the_inventory_never_declared():
    root, s = world(holdout=False)
    provide_holdout(s, declare=False)
    out, ok = dev_cycle(s, "1")
    assert not clean(ok) and failed(out, "record names a hold-out the inventory declared") and "no such hold-out is declared" in str(out), out


def test_holdout_written_by_the_developer_then_declared():                   # as on the test system until this round
    root, s = world(holdout=False)
    provide_holdout(s, by=DEV)
    out, ok = dev_cycle(s, "1")
    assert failed(out, "written on record only by the hold-out owner"), out


def test_holdout_older_than_the_ledger():
    root = t5.tempfile.mkdtemp()
    s = {n: t5.LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN)}
    d = provide_holdout(s, declare=False)                                    # written before the start declaration
    time.sleep(0.01)
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    control.declare_holdout(s[INV], B, M, d)
    out, ok = dev_cycle(s, "1")
    assert failed(out, "written on record only by the hold-out owner") and "its creation is not on record" in str(out), out


def test_owner_writes_the_holdout_again_after_declaring_it():
    root, s = world()
    s[OWN].write_table(DB, CFG["schema"], CFG["table"], synthetic(3000, seed=999, start_id=999 * 1000 + 10**6))
    out, ok = dev_cycle(s, "1")
    assert failed(out, "written on record only by the hold-out owner") and "after the declaration" in str(out), out


def test_record_names_another_copy_of_a_declared_holdout():
    root, s = world()
    s[OWN].snapshot(DB, "later-copy")
    out, ok = cycle_on(s, "1", CFG["table"], "later-copy")
    assert failed(out, "record names a hold-out the inventory declared"), out


# ------------------------------------------------------------------ N33: a new start declaration
def test_new_start_that_names_no_earlier_one():                              # ninth review, EP1
    root, s = world()
    HOLD(DEV)(s); checkpoint(s[INV], s[DEV], B)
    assert not clean(dev_cycle(s, "1")[1])
    with new_start():
        body = dict(control.jload(s[INV], B, control.gkey("r10")), epoch="next", declared_at=control.now().isoformat())
        s[INV].put_object(B, control.GENESIS, json.dumps(body).encode())      # a faulty inventory: no link, no reason
        out, ok = dev_cycle(s, "2")
        assert not clean(ok) and failed(out, "names the start before it") and "everything before it would be forgotten" in str(out), out


def test_new_start_needs_a_reason():
    root, s = world()
    with new_start():
        assert "needs a recorded reason" in refused(lambda: genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN))


def test_new_start_carries_the_spent_holdout():
    root, s = world()
    HOLD(DEV)(s); checkpoint(s[INV], s[DEV], B)
    with new_start():
        declare_next(s)
        out, ok = dev_cycle(s, "2")
        assert not clean(ok) and failed(out, SPENT) and "under start r10" in str(out), out
        assert ok["start_declarations"]["chained_before_it"] == ["r10"], ok


def test_read_after_the_last_seal_is_still_carried():
    root, s = world()
    dev_cycle(s, "1")
    HOLD(DEV)(s)                                                             # no seal follows under the first start
    with new_start():
        declare_next(s)
        out, ok = dev_cycle(s, "2")
        assert failed(out, SPENT) and "under start r10" in str(out), out


def test_new_start_carries_what_was_left_unexplained():
    root, s = world()
    side_read(s); checkpoint(s[INV], s[DEV], B)
    with new_start():
        declare_next(s)
        dev_cycle(s, "2", validate_it=False)
        out, ok = check(s, "2")
        assert not clean(ok) and failed(out, "left unexplained under earlier start declarations; 1 not disposed under this one"), out
        n, k = dispose_all(s, "bureau extract opened by mistake under the earlier start")
        out, ok = check(s, "2")
        assert clean(ok) and ok["dispositions_relied_on"] == [n] and ok["reads_carried_from_earlier_starts"] == {"carried": 1, "not_disposed": 0}, out


def test_new_start_the_validation_function_did_not_accept():
    root, s = world()
    with new_start():
        declare_next(s, accept=False)
        out, ok = dev_cycle(s, "2")
        assert not clean(ok) and failed(out, "accepted by the validation function"), out


def test_clean_work_continues_across_a_new_start_and_is_counted():
    keep = control.HOLDOUT_USES_ALLOWED
    try:
        control.HOLDOUT_USES_ALLOWED = 2
        root, s = world()
        assert clean(dev_cycle(s, "1")[1])
        with new_start():
            declare_next(s)
            out, ok = dev_cycle(s, "2")
            assert clean(ok) and ok["holdout"]["earlier_users"] == ["1 (r10)"], out
            body = control.jload(s[VAL], B, f"validation/{M}/2.json")
            assert body["start_declarations"]["chained_before_it"] == ["r10"] and body["start_declarations"]["reason"], body
            out, ok = dev_cycle(s, "3")
            assert failed(out, "hold-out used by 2 earlier development(s) validated clean"), out
    finally:
        control.HOLDOUT_USES_ALLOWED = keep


def test_earlier_ledger_altered_after_the_new_start():
    root, s = world()
    dev_cycle(s, "1")
    with new_start():
        declare_next(s)
        d = os.path.join(root, "objects", B, control.lprefix("r10") + "000000.jsonl")
        f = os.path.join(d, sorted(os.listdir(d))[-1])
        lines = open(f).read().splitlines()
        open(f, "w").write("\n".join(lines[:-1]) + "\n")
        out, ok = dev_cycle(s, "2")
        assert not clean(ok) and failed(out, "is chained without gaps"), out


def test_a_third_start_must_name_the_second():
    root, s = world()
    with new_start("second"):
        declare_next(s)
        with new_start("third"):
            time.sleep(0.01)
            body = dict(control.jload(s[INV], B, control.gkey("second")), epoch="third", declared_at=control.now().isoformat())
            body["previous_start"] = dict(body["previous_start"])                # still pointing at the first: the second is skipped
            s[INV].put_object(B, control.GENESIS, json.dumps(body).encode())
            accept_start(s[VAL], B)
            out, ok = dev_cycle(s, "2")
            assert not clean(ok) and failed(out, "names the start before it (second)"), out

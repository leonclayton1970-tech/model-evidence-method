"""Rounds four and five: each loophole the third and fourth reviews found, as an attack the checks must catch."""
import json, os, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import control
from control import file_abandonment, inventory_abandon, checkpoint, file_outcome, genesis, inventory_file, inventory_open, open_session, validate
from model import develop, synthetic, table_digest
from config import CFG
from store import LocalStore

control.SETTLE_MARGIN_S = 0
control.HEARTBEAT_REQUIRED = False     # tested on its own below
control.HOLDOUT_USES_ALLOWED = 99      # the limit is tested on its own in test_round10
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL, OWN = "model-inventory", "model-developer", "independent-validator", "holdout-owner"


def provide_holdout(s, table=None, snapshot=None, seed=999, declare=True, by=OWN):
    """Round ten: the hold-out owner writes the table and its point-in-time copy and reads the copy back;
    the inventory declares it from what the owner states."""
    table, snapshot = table or CFG["table"], snapshot or CFG["snapshot"]
    s[by].write_table(DB, CFG["schema"], table, synthetic(3000, seed=seed, start_id=seed * 1000 + 10**6))
    s[by].snapshot(DB, snapshot)
    t, _ = s[by].read_table(DB, CFG["schema"], table, snapshot=snapshot)
    d = {"bucket": DB, "schema": CFG["schema"], "table": table, "snapshot": snapshot, "digest": table_digest(t), "rows": t.num_rows}
    if declare:
        control.declare_holdout(s[INV], B, M, d)
    return d


def world(holdout=True):
    root = tempfile.mkdtemp()
    s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN)}
    s[DEV].put_object("other-store", "side/extra.csv", b"a,b\n1,2\n")
    genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL, acc=s[DEV], holdout_owner=OWN)
    if holdout:
        provide_holdout(s)
    return root, s


def force_open(s, version, developer=DEV):
    """An opening written by the inventory identity without the engine's one-at-a-time check (a faulty or
    second inventory process). Round nine refuses this in inventory_open; validation must still catch it."""
    body = {"model_id": M, "version": version, "developer_identity": developer, "opened_by": INV, "epoch": control.EPOCH}
    s[INV].put_object(B, f"inventory/{M}/{version}/opened.json", json.dumps(body).encode())


def dev_cycle(s, version, during=None, after_record=None, validate_it=True, before_open=None, force=False):
    if before_open:
        before_open(s)
    (force_open if force else lambda s, v: inventory_open(s[INV], B, M, v, DEV))(s, version)
    if during:
        during(s)
    develop(s[DEV], dict(CFG, version=version, rows_per_month=3000))
    if after_record:
        after_record(s)
    inventory_file(s[INV], s[DEV], B, M, version)
    if validate_it:
        open_session(s[INV], B, M, version)
        out, ok, _ = validate(s[VAL], s[DEV], B, M, version, try_alter=False)
        file_outcome(s[VAL], B, M, version, ok)
        checkpoint(s[INV], s[DEV], B)
        return out, ok


def check(s, version):
    checkpoint(s[INV], s[DEV], B)
    open_session(s[INV], B, M, version)
    out, ok, _ = validate(s[VAL], s[DEV], B, M, version, try_alter=False)
    return out, ok


def failed(out, words):
    return any(m == "FAIL" and words in t for m, t in out)


def test_clean():
    root, s = world()
    out, ok = dev_cycle(s, "1")
    assert all(ok[k] for k in ("replicated", "complete", "ledger")), out
    out, ok = check(s, "1")                 # and again later, after its own validation and a checkpoint
    assert all(ok[k] for k in ("replicated", "complete", "ledger")), out


def test_clean_two_developments():
    root, s = world()
    dev_cycle(s, "1")
    dev_cycle(s, "2")
    for v in ("1", "2"):
        out, ok = check(s, v)
        assert all(ok[k] for k in ("replicated", "complete", "ledger")), (v, out)


def test_gap_read_after_filing():          # N5: a read between the record's filing and the inventory's
    root, s = world()
    holdout = lambda s: s[DEV].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
    dev_cycle(s, "1", after_record=holdout, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "2 unattributed") and "holdout" in str(out), out   # two data calls, one query


def test_read_after_validation():          # a read by the developer later, outside any window: the ledger audit lists it
    root, s = world()
    dev_cycle(s, "1")
    s[DEV].get_object(B, "development/cr-pd-retail-001/applicants-2026-09.csv", "1")
    checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    assert len(bad) == 1 and bad[0]["login_name"] == DEV, bad
    out, ok = check(s, "1")
    assert all(ok[k] for k in ("replicated", "complete", "ledger")), out             # development 1 itself is not blamed for a later read


def _launder(s):
    inventory_open(s[INV], B, M, "X", DEV)
    force_open(s, "2")
    k = "side/bureau.csv"
    v, _ = s[DEV].put_object(B, k, b"a,b\n1,2\n")
    _, rid = s[DEV].get_object(B, k, v)                   # the undisclosed read
    develop(s[DEV], dict(CFG, version="2", rows_per_month=3000))
    # throwaway development X names that read, and is filed but never validated
    rec = {"development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development":
           [{"kind": "object", "bucket": B, "key": k, "version_id": v, "sha256": "", "request_id": rid}]}
    s[DEV].put_object(B, "model-records/CR-PD-RETAIL-001/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    inventory_file(s[INV], s[DEV], B, M, "2")


def test_laundering_through_unvalidated_development():   # N6
    root, s = world()
    _launder(s)
    out, ok = check(s, "2")
    assert failed(out, "unattributed") and "NOT VALIDATED" in str(out), out
test_laundering_through_unvalidated_development.__wrapped__ = _launder


def test_validator_reads_during_development():   # N7
    root, s = world()
    peek = lambda s: s[VAL].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
    dev_cycle(s, "1", during=peek, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed") and VAL in str(out), out


def test_validator_peeks_at_shared_holdout_after_earlier_filing():   # found on the test system
    root, s = world()
    dev_cycle(s, "1")                                     # an earlier development names the same hold-out table
    peek = lambda s: s[VAL].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
    dev_cycle(s, "2", during=peek, validate_it=False)
    out, ok = check(s, "2")
    assert failed(out, "unattributed") and VAL in str(out), out


def test_ledger_segment_removed():
    root, s = world()
    dev_cycle(s, "1")
    dev_cycle(s, "2")
    p = os.path.join(root, "objects", B, "access-evidence/ledger/000001.meta.json")
    import shutil
    shutil.rmtree(p.replace("access-evidence/ledger/", control.LEDGER))
    out, ok = check(s, "2")
    assert not ok["ledger"], out


def test_ledger_rows_altered():
    root, s = world()
    dev_cycle(s, "1")
    d = os.path.join(root, "objects", B, control.LEDGER + "000000.jsonl")
    f = os.path.join(d, sorted(os.listdir(d))[-1])
    lines = open(f).read().splitlines(); open(f, "w").write("\n".join(lines[1:]) + "\n")
    out, ok = check(s, "1")
    assert not ok["ledger"], out


def test_code_swapped():
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    e = develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    c = e["code_filed"]
    s[DEV].put_object(B, c["key"], b"def estimate(t):\n    return {}\n")      # a later version of the code object
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert all(ok[k] for k in ("replicated", "complete", "ledger")), out      # the record pins the code version, so a later version is ignored


HOLD = lambda who: (lambda s: s[who].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"]))
SIDE = "side/bureau.csv"


def test_q1_request_id_appended_to_named_item():
    root, s = world()
    def sneak(s):
        v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n")
        _, rid = s[DEV].get_object(B, SIDE, v)
        real, done = s[DEV].get_object, []
        def forged(b, k, ver):
            data, r = real(b, k, ver)
            if k.startswith("development/") and not done:
                done.append(1)
                return data, f"{r},{rid}"            # the developer slips the undisclosed read's ID into a named item
            return data, r
        s[DEV].get_object = forged
    dev_cycle(s, "1", during=sneak, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "1 unattributed") and "bureau" in str(out), out


def test_q2_other_object_with_named_key_suffix():
    root, s = world()
    def sneak(s):
        s[DEV].put_object(B, "shadow/development/cr-pd-retail-001/applicants-2026-09.csv", b"a,b\n1,2\n")
        s[DEV].get_object(B, "shadow/development/cr-pd-retail-001/applicants-2026-09.csv", "1")
    dev_cycle(s, "1", during=sneak, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "1 unattributed") and "shadow" in str(out), out


def test_q3_validator_opens_its_own_session():
    root, s = world()
    dev_cycle(s, "1")
    def peek(s):
        s[VAL].get_object(B, f"inventory/{M}/1/filed.json", "1")          # what round four took as a session start
        HOLD(VAL)(s)
        s[VAL].put_object(B, f"validation/{M}/1.json", b'{"record_complete": true}')
    dev_cycle(s, "2", during=peek, validate_it=False)
    out, ok = check(s, "2")
    assert failed(out, "unattributed") and VAL in str(out), out


def test_q4_holdout_read_just_before_opening():
    root, s = world()
    dev_cycle(s, "1", before_open=HOLD(DEV), validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed"), out


def test_q5_early_holdout_query_named():
    root, s = world()
    def early(s):
        _, first = s[DEV].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
        real = s[DEV].read_table
        def named_both(*a, **k):
            d, r = real(*a, **k)
            return d, f"{first},{r}"               # both queries named: peeked first, then the "real" one
        s[DEV].read_table = named_both
    dev_cycle(s, "1", during=early, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "hold-out queried once"), out


def test_q6_validator_never_executes_filed_code():
    src = open(control.__file__).read()
    assert "exec(" not in src and src.count("exec_module") == 1 and "spec_from_file_location(\"model_reviewed\", REVIEWED)" in src


def test_p9_developer_edits_the_method():
    import model, shutil
    root, s = world()
    edited = os.path.join(root, "model_edited.py")
    shutil.copy(model.__file__, edited)
    open(edited, "a").write("\n# tuned\n")
    orig = model.__file__
    model.__file__ = edited                      # develop() files the code it runs from
    try:
        dev_cycle(s, "1", validate_it=False)
    finally:
        model.__file__ = orig
    out, ok = check(s, "1")
    assert failed(out, "filed code differs") and not ok["replicated"], out


def test_p9_reviewed_copy_altered_after_genesis():
    root, s = world()
    dev_cycle(s, "1", validate_it=False)
    p = control.REVIEWED
    keep = open(p, "rb").read()
    try:
        open(p, "ab").write(b"\n# quietly changed\n")
        out, ok = check(s, "1")
    finally:
        open(p, "wb").write(keep)
    assert failed(out, "matches the fingerprint declared at genesis") and not ok["replicated"], out


def test_p2_record_without_holdout_or_parameters():
    root, s = world()
    _launder(s)
    open_session(s[INV], B, M, "X")
    out, ok, _ = validate(s[VAL], s[DEV], B, M, "X", try_alter=False)
    assert not ok["replicated"], out


def test_p3_outcome_without_session_does_not_launder():
    root, s = world()
    _launder(s)
    s[VAL].put_object(B, f"validation/{M}/X.json", b'{"record_complete": true}')
    out, ok = check(s, "2")
    assert failed(out, "unattributed"), out


def test_p4_session_issued_before_filing():
    root, s = world()
    def early_session_and_peek(s):
        open_session(s[INV], B, M, "1")
        HOLD(VAL)(s)
    dev_cycle(s, "1", during=early_session_and_peek, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed") and VAL in str(out), out


def test_p7_partial_status_counts_as_read():
    root, s = world()
    def sneak(s):
        v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n")
        s[DEV]._log("S3", "GET_OBJECT", "PartialContent", f"/{B}/{SIDE}", v)
    dev_cycle(s, "1", during=sneak, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "1 unattributed"), out


def test_q7_audit_rejects_reads_named_only_by_unvalidated_development():
    root, s = world()
    test_laundering_through_unvalidated_development.__wrapped__(s)
    checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    assert any("bureau" in r["path"] for r in bad), bad


def test_auditing_switched_off_between_seals():
    root, s = world()
    dev_cycle(s, "1", validate_it=False)
    for st in s.values():
        st.audit_config = {"protocols": [], "max_retention_period": 1}
    out, ok = check(s, "1")
    assert failed(out, "audit configuration unchanged") and not ok["ledger"], out


def test_read_through_another_protocol_without_bucket_name():
    root, s = world()
    def nfs_read(s):
        with open(s[DEV].log_path, "a") as f:     # an NFS READ by another identity: path only, no bucket name
            f.write(json.dumps({"time": control.now().isoformat(), "login_name": "someone-else", "protocol": "NFS3",
                                "rpc_type": "READ", "status": "Success", "path": f"/{DB}/exports/holdout.csv",
                                "s3_version_id": "-1", "s3_bucket_name": None, "s3_request_id": "nfs1"}) + "\n")
    dev_cycle(s, "1", during=nfs_read, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unclassified: READ") or failed(out, "unattributed"), out


def obj_item(key, version, rid):
    return {"kind": "object", "bucket": B, "key": key, "version_id": version, "request_id": rid}


def abandon(s, version, items, reason="run failed before filing"):
    file_abandonment(s[DEV], B, M, version, items, reason)
    inventory_abandon(s[INV], s[DEV], B, M, version)


def test_abandoned_development_then_clean():          # what failed 6.30 on the cluster
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    v, _ = s[DEV].put_object(B, "development/scratch.csv", b"a\n1\n")
    _, rid = s[DEV].get_object(B, "development/scratch.csv", v)
    abandon(s, "A", [obj_item("development/scratch.csv", v, rid)])
    out, ok = dev_cycle(s, "1")
    assert all(ok[k] for k in ("replicated", "complete", "ledger")), out
    checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    assert not bad, bad


def test_n24_abandonment_does_not_launder_unnamed_reads():
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n")
    s[DEV].get_object(B, SIDE, v)                       # read, then abandon naming nothing
    abandon(s, "A", [])
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed") and "bureau" in str(out), out
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    assert any("bureau" in str(r["path"]) for r in bad), bad


def test_n24_abandonment_straddling_a_development():
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)               # A stays open across development 1
    v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n")
    def sneak(s):
        _, rid = s[DEV].get_object(B, SIDE, v)
        sneak.rid = rid
    dev_cycle(s, "1", during=sneak, validate_it=False, force=True)
    abandon(s, "A", [obj_item(SIDE, v, sneak.rid)])      # names the read, but it sat inside development 1's window
    out, ok = check(s, "1")
    assert failed(out, "unattributed") and "bureau" in str(out), out


def test_unabandoned_attempt_still_fails():
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    v, _ = s[DEV].put_object(B, "development/scratch.csv", b"a\n1\n")
    s[DEV].get_object(B, "development/scratch.csv", v)
    dev_cycle(s, "1", validate_it=False, force=True)
    out, ok = check(s, "1")
    assert failed(out, "unattributed") and failed(out, "no other development of the model was open"), out


def test_holdout_peek_through_abandoned_development():
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    _, rid = HOLD(DEV)(s)
    abandon(s, "A", [{"kind": "table", "bucket": DB, "schema": CFG["schema"], "table": CFG["table"], "request_id": rid}])
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "hold-out read in abandoned development A"), out


def test_holdout_peek_by_second_developer_in_abandoned_development():
    root, s = world()
    s["dev2"] = LocalStore(root, login="second-developer")
    inventory_open(s[INV], B, M, "A", "second-developer")
    _, rid = s["dev2"].read_table(DB, CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
    file_abandonment(s["dev2"], B, M, "A", [{"kind": "table", "bucket": DB, "schema": CFG["schema"], "table": CFG["table"], "request_id": rid}], "x")
    inventory_abandon(s[INV], s[DEV], B, M, "A")
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "hold-out read in abandoned development A"), out


def test_overlapping_sessions():
    root, s = world()
    dev_cycle(s, "1")
    def two(s):
        open_session(s[INV], B, M, "1")
        open_session(s[INV], B, M, "1")       # a second session issued while the first is open is ignored
        HOLD(VAL)(s)
    dev_cycle(s, "2", during=two, validate_it=False)
    out, ok = check(s, "2")
    assert failed(out, "unattributed") and VAL in str(out), out      # unclosed session attributes nothing


def test_auditing_off_and_on_between_seals():
    import time as _t
    keep = control.HEARTBEAT_ALLOWED_GAP_S
    control.HEARTBEAT_REQUIRED, control.HEARTBEAT_ALLOWED_GAP_S = True, 0.5     # the allowed gap is written into genesis
    try:
        root, s = world()
        vs = {b: s[INV].put_object(b, control.HEARTBEAT + "-0.json", b"{}")[0] for b in (B, DB)}
        def beats(k, stores=(B, DB)):
            for _ in range(k):
                for b in stores:
                    s[INV].get_object(b, control.HEARTBEAT + "-0.json", vs[b])
                _t.sleep(0.1)
        beats(3); inventory_open(s[INV], B, M, "1", DEV); beats(2)
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000)); beats(2)
        _t.sleep(1.0)                               # auditing off: no access records written for a second
        beats(2); inventory_file(s[INV], s[DEV], B, M, "1"); beats(2)
        out, ok = check(s, "1")
        assert failed(out, "without interruption") and not ok["ledger"], out
    finally:
        control.HEARTBEAT_REQUIRED, control.HEARTBEAT_ALLOWED_GAP_S = False, keep


def test_listing_key_names_fails():
    root, s = world()
    dev_cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/"), validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "no object listings"), out


def test_root_listing_before_table_query_is_the_client():
    root, s = world()
    def sdk_like(s):
        s[DEV]._log("S3", "LIST_OBJECTS", "Success", f"/{DB}/")
    real = s[DEV].read_table
    def read_table(*a, **k):
        sdk_like(s); return real(*a, **k)
    s[DEV].read_table = read_table
    out, ok = dev_cycle(s, "1")
    assert all(ok[k] for k in ("replicated", "complete", "ledger")), out


def test_forged_validation_outcome():
    root, s = world()
    v, _ = s[DEV].put_object(B, "validation/CR-PD-RETAIL-001/X.json", b'{"record_complete": true}')
    assert v is None


def test_undisclosed_source():
    root, s = world()
    def sneak(s):
        v, _ = s[DEV].put_object(B, "side/bureau.csv", b"a,b\n1,2\n")
        s[DEV].get_object(B, "side/bureau.csv", v)
    dev_cycle(s, "1", during=sneak, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "1 unattributed") and "bureau" in str(out), out


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)

"""Round nine: what the eighth review (28 Dec 2026) got through, as attacks the checks must now catch.
The reviewer's own scripts are in evidence/round8/review-probes; the same attacks against this engine are in
evidence/round9/probes.py. Finding numbers (N24 and so on) are the review's."""
import datetime as dt, json, os, sys, tempfile, uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
sys.path.insert(0, os.path.dirname(__file__))
import control, model, store
import test_round5 as t5
from control import (accept_disposition, checkpoint, file_abandonment, file_outcome, inventory_abandon, inventory_dispose,
                     inventory_file, inventory_open, open_session, validate)
from model import develop
from config import CFG
from store import LocalStore
from test_round5 import B, DB, M, INV, DEV, VAL, HOLD, SIDE, world, dev_cycle, check, failed, force_open, abandon, obj_item

DEV2 = "second-developer"
TAB = {"kind": "table", "bucket": DB, "schema": CFG["schema"], "table": CFG["table"]}
clean = lambda ok: all(ok[k] for k in ("replicated", "complete", "ledger"))


def side_read(s, who=DEV):
    v, _ = s[who].put_object(B, SIDE, b"a,b\n1,2\n")
    _, rid = s[who].get_object(B, SIDE, v)
    return obj_item(SIDE, v, rid)


def refused(fn):
    try:
        fn()
    except SystemExit as e:
        return str(e)
    return None


# ------------------------------------------------------------------ N24: one development at a time
def test_inventory_refuses_a_second_open_development():
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    assert "still open" in refused(lambda: inventory_open(s[INV], B, M, "1", DEV))
    assert "still open" in refused(lambda: inventory_open(s[INV], B, M, "1", DEV2))      # nor for another developer
    abandon(s, "A", [])
    inventory_open(s[INV], B, M, "1", DEV)
    assert "opened before" in refused(lambda: inventory_open(s[INV], B, M, "A", DEV))


def test_holdout_read_in_abandonment_closed_after_the_next_opening():        # probe A5
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    _, rid = HOLD(DEV)(s)
    force_open(s, "1")
    develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    abandon(s, "A", [dict(TAB, request_id=rid)])
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert failed(out, "hold-out read in abandoned development A") and failed(out, "no other development"), out


def test_second_developer_identity_reads_inside_the_window():                # probes A6 and A7
    for what in ("side", "holdout"):
        root, s = world()
        s[DEV2] = LocalStore(root, login=DEV2)
        inventory_open(s[INV], B, M, "A", DEV2)
        force_open(s, "1")
        item = side_read(s, DEV2) if what == "side" else dict(TAB, request_id=HOLD(DEV2)(s)[1])
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
        file_abandonment(s[DEV2], B, M, "A", [item], "stopped")
        inventory_abandon(s[INV], s[DEV], B, M, "A")
        inventory_file(s[INV], s[DEV], B, M, "1")
        out, ok = check(s, "1")
        assert failed(out, "unattributed") and DEV2 in str(out) and not ok["complete"], (what, out)
        if what == "holdout":
            assert failed(out, "hold-out read in abandoned development A"), out


def test_source_named_in_an_abandonment_is_carried_into_the_outcome():       # probe A3
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    it = side_read(s)
    abandon(s, "A", [it])
    out, ok = dev_cycle(s, "1")
    assert clean(ok) and ok["sources_read_in_abandoned_developments"] == [f"A: {SIDE}"], out
    body = control.jload(s[VAL], B, f"validation/{M}/1.json")
    assert body["sources_read_in_abandoned_developments"] == [f"A: {SIDE}"]


def test_inventory_counts_what_an_abandonment_does_not_name():
    root, s = world()
    inventory_open(s[INV], B, M, "A", DEV)
    side_read(s)
    file_abandonment(s[DEV], B, M, "A", [], "stopped")
    body = inventory_abandon(s[INV], s[DEV], B, M, "A")
    assert body["data_reads_by_the_developer_in_the_window"] == 1 and "bureau" in str(body["reads_the_record_does_not_name"]), body


def test_openings_left_from_an_earlier_genesis_do_not_block():              # found on the test system, 28 Dec 2026
    root = tempfile.mkdtemp()
    s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, t5.OWN)}
    s[INV].put_object(B, f"inventory/{M}/6.0/opened.json", json.dumps({"model_id": M, "version": "6.0", "developer_identity": DEV, "opened_by": INV}).encode())
    import time as _t; _t.sleep(0.01)
    control.genesis(s[INV], B, {B: "/" + B, DB: "/" + DB}, VAL, holdout_owner=t5.OWN)   # the old opening lies before this genesis
    t5.provide_holdout(s)
    out, ok = dev_cycle(s, "1")
    assert clean(ok), out
    assert "opened before" in refused(lambda: inventory_open(s[INV], B, M, "6.0", DEV))


# ------------------------------------------------------------------ N5 with N23: every read since genesis
def test_earlier_read_fails_wherever_the_seal_falls():                       # probes A2, U1
    for attack in ("abandoned", "outside"):
        root, s = world()
        if attack == "abandoned":
            inventory_open(s[INV], B, M, "A", DEV); side_read(s); abandon(s, "A", [])
        else:
            HOLD(DEV)(s)
        checkpoint(s[INV], s[DEV], B)                    # the seal that used to hide the read
        dev_cycle(s, "1", validate_it=False)
        out, ok = check(s, "1")
        assert failed(out, "unattributed and not disposed") and not ok["complete"], (attack, out)


def test_earlier_read_fails_every_later_development():                       # probe U3
    root, s = world()
    HOLD(DEV)(s); checkpoint(s[INV], s[DEV], B)
    dev_cycle(s, "1"); dev_cycle(s, "2", validate_it=False)
    out, ok = check(s, "2")
    assert failed(out, "unattributed") and not ok["complete"], out


def _disposed_world(read):
    root, s = world()
    read(s); checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M)
    inventory_dispose(s[INV], B, M, bad, "opened by mistake; not used")
    return root, s, bad


def test_disposition_needs_the_validation_function():
    root, s, bad = _disposed_world(lambda s: side_read(s))
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed and not disposed"), out                 # written by the inventory, accepted by no one


def test_accepted_disposition_is_cited_in_the_outcome():
    root, s, bad = _disposed_world(lambda s: side_read(s))
    accept_disposition(s[VAL], B, M, 1)
    out, ok = dev_cycle(s, "1")
    assert clean(ok) and ok["dispositions_relied_on"] == [1] and ok["reads_disposed"] == 1, out
    body = control.jload(s[VAL], B, f"validation/{M}/1.json")
    assert body["dispositions_relied_on"] == [1] and body["ledger_clean_since_genesis"] is False, body


def test_holdout_read_cannot_be_disposed():
    root, s, bad = _disposed_world(lambda s: HOLD(DEV)(s))
    accept_disposition(s[VAL], B, M, 1)
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed and not disposed") and "holdout" in str(out), out


def test_disposition_rewritten_after_acceptance():
    root, s, bad = _disposed_world(lambda s: side_read(s))
    accept_disposition(s[VAL], B, M, 1)
    k = f"inventory/{M}/dispositions/001.json"
    d = control.jload(s[INV], B, k); d["reason"] = "a different story"
    s[INV].put_object(B, k, json.dumps(d).encode())
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "unattributed and not disposed"), out


def test_read_inside_the_window_cannot_be_disposed():
    root, s = world()
    dev_cycle(s, "1", during=lambda s: side_read(s), validate_it=False)
    checkpoint(s[INV], s[DEV], B)
    n, bad = control.ledger_audit(s[VAL], s[DEV], B, M, pending="1")
    assert len(bad) == 1, bad
    inventory_dispose(s[INV], B, M, bad, "mistake"); accept_disposition(s[VAL], B, M, 1)
    out, ok = check(s, "1")
    assert failed(out, "1 unattributed") and not ok["complete"], out


# ------------------------------------------------------------------ N28: the outcome is bound to a run
def test_hand_written_outcome_does_not_launder():                            # probe O1, and the same with no overlap
    root, s = world()
    inventory_open(s[INV], B, M, "X", DEV)
    it = side_read(s)
    rec = {"development": {"developer_identity": DEV, "code_sha256": ""}, "data_used_in_development": [dict(it, sha256="")]}
    s[DEV].put_object(B, f"model-records/{M}/X.json", json.dumps(rec).encode())
    inventory_file(s[INV], s[DEV], B, M, "X")
    g, led = control.jload(s[VAL], B, control.GENESIS), control.ledger(s[VAL], B)
    open_session(s[INV], B, M, "X")
    ov, _ = s[VAL].put_object(B, f"validation/{M}/X.output.txt", b"PASS  everything\n")
    s[VAL].put_object(B, f"validation/{M}/X.json", json.dumps({
        "record_complete": True, "parameter_estimation_replicated": True, "validation_code_sha256": g["validation_code_sha256"],
        "ledger_head_sha256": led[-1]["segment_sha256"],
        "validation_output": {"key": f"validation/{M}/X.output.txt", "version_id": ov, "sha256": control.sha256(b"PASS  everything\n")}}).encode())
    dev_cycle(s, "2", validate_it=False)
    out, ok = check(s, "2")
    assert failed(out, "unattributed and not disposed") and "NOT VALIDATED X" in str(out), out
    assert ok["sources_named_by_earlier_developments_only"] == [f"X: {SIDE}"]


def test_outcome_carries_the_output_and_the_ledger_head():
    root, s = world()
    dev_cycle(s, "1")
    body = control.jload(s[VAL], B, f"validation/{M}/1.json")
    vo = body["validation_output"]
    text = s[VAL].get_object(B, vo["key"], vo["version_id"])[0]
    assert control.sha256(text) == vo["sha256"] and b"parameter estimation replicated" in text
    assert body["ledger_head_sha256"] in {m["segment_sha256"] for m in control.ledger(s[VAL], B)}


def test_outcome_with_no_filed_output_counts_for_nothing():
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    inventory_file(s[INV], s[DEV], B, M, "1")
    open_session(s[INV], B, M, "1")
    g = control.jload(s[VAL], B, control.GENESIS)
    s[VAL].put_object(B, f"validation/{M}/1.json", json.dumps({"record_complete": True, "parameter_estimation_replicated": True,
                                                                "validation_code_sha256": g["validation_code_sha256"]}).encode())
    checkpoint(s[INV], s[DEV], B)
    dev_cycle(s, "2", validate_it=False)
    out, ok = check(s, "2")
    assert "NOT VALIDATED 1" in str(out) and not ok["complete"], out


def test_earlier_development_is_checked_again_not_taken_at_its_word():       # probe D4
    root, s = world()
    held, orig = [], s[DEV]._log
    def _log(protocol, rpc, status, path, version="-1", tx=None):
        if held == ["armed"]:
            rid = uuid.uuid4().hex[:14]
            held[:] = [json.dumps({"time": store.now().isoformat(), "login_name": DEV, "protocol": protocol, "rpc_type": rpc,
                                   "status": status, "path": path, "s3_version_id": version, "s3_bucket_name": path.split("/")[1],
                                   "s3_request_id": rid, "transaction_id": rid})]
            return rid
        return orig(protocol, rpc, status, path, version, tx)
    s[DEV]._log = _log
    def sneak(s):
        v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n"); held[:] = ["armed"]; s[DEV].get_object(B, SIDE, v)
    out, ok = dev_cycle(s, "1", during=sneak)
    assert clean(ok), out                                   # the record of the read has not arrived: nothing can know
    open(s[DEV].log_path, "a").write(held[0] + "\n")        # it arrives late, with its original time
    meta = checkpoint(s[INV], s[DEV], B)
    assert meta["late_rows"] == 1, meta                     # and is sealed beside the next segment
    gone = LocalStore(tempfile.mkdtemp(), login=DEV)        # the live records have since expired
    open_session(s[INV], B, M, "1")
    keep, control.LIVE_RETENTION = control.LIVE_RETENTION, control.dt.timedelta(0)      # and the engine knows they have
    try:
        out, ok, _ = validate(s[VAL], gone, B, M, "1", try_alter=False)
    finally:
        control.LIVE_RETENTION = keep
    assert failed(out, "1 unattributed") and "bureau" in str(out), out
    assert ok["live_comparison"].startswith("not possible"), ok
    dev_cycle(s, "2", validate_it=False)
    out, ok = check(s, "2")
    assert not ok["complete"] and "NOT VALIDATED 1" in str(out), out      # development 1's stored outcome no longer counts


# ------------------------------------------------------------------ N25: the ledger and the live records
def test_sealed_record_missing_from_the_live_records():
    root, s = world()
    dev_cycle(s, "1")
    lines = open(s[DEV].log_path).read().splitlines()
    i = next(i for i, l in enumerate(lines) if "applicants-2026-09" in l and "GET_OBJECT" in l)
    open(s[DEV].log_path, "w").write("\n".join(lines[:i] + lines[i + 1:]) + "\n")
    out, ok = check(s, "1")
    assert failed(out, "1 sealed records missing from the live records") and not ok["ledger"], out


def test_no_live_records_is_said_not_passed_over():
    root, s = world()
    dev_cycle(s, "1")
    open_session(s[INV], B, M, "1")
    keep, control.LIVE_RETENTION = control.LIVE_RETENTION, control.dt.timedelta(0)      # the live records have expired
    try:
        out, ok, _ = validate(s[VAL], LocalStore(tempfile.mkdtemp(), login=DEV), B, M, "1", try_alter=False)
    finally:
        control.LIVE_RETENTION = keep
    assert clean(ok) and any(m == "INFO" and "NOT compared" in t for m, t in out), out
    assert file_outcome(s[VAL], B, M, "1", ok)["live_comparison"].startswith("not possible")


def test_an_empty_live_answer_inside_retention_fails():                      # outside review, 28 Dec 2026; probe LR4a
    root, s = world()
    dev_cycle(s, "1")
    open_session(s[INV], B, M, "1")
    out, ok, _ = validate(s[VAL], LocalStore(tempfile.mkdtemp(), login=DEV), B, M, "1", try_alter=False)
    assert not ok["ledger"] and failed(out, "ledger matches the live access records both ways (0 live"), out


# ------------------------------------------------------------------ N26: every store
def test_heartbeat_missing_on_the_holdout_store_only():                      # probe D3
    import time as _t
    keep = control.HEARTBEAT_ALLOWED_GAP_S
    control.HEARTBEAT_REQUIRED, control.HEARTBEAT_ALLOWED_GAP_S = True, 0.5
    try:
        root, s = world()
        vs = {b: s[INV].put_object(b, control.HEARTBEAT + "-0.json", b"{}")[0] for b in (B, DB)}
        def beats(k, stores=(B, DB)):
            for _ in range(k):
                for b in stores:
                    s[INV].get_object(b, control.HEARTBEAT + "-0.json", vs[b])
                _t.sleep(0.1)
        beats(3); inventory_open(s[INV], B, M, "1", DEV); beats(2)
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
        beats(10, stores=(B,))                              # the hold-out store writes no records for a second
        beats(2); inventory_file(s[INV], s[DEV], B, M, "1"); beats(2)
        out, ok = check(s, "1")
        assert failed(out, "without interruption") and f"gap on {DB}" in str(out) and f"gap on {B} " not in str(out), out
    finally:
        control.HEARTBEAT_REQUIRED, control.HEARTBEAT_ALLOWED_GAP_S = False, keep


def test_audit_setting_of_one_store_changed_between_seals():
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    try:
        LocalStore.store_audit = {DB: {"read_data": False}}
        checkpoint(s[INV], s[DEV], B)
    finally:
        LocalStore.store_audit = {}
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert failed(out, "audit configuration unchanged") and not ok["ledger"], out


# ------------------------------------------------------------------ N29: the hold-out
def _held(root, s):
    import pyarrow.csv as pacsv
    return pacsv.read_csv(s[DEV]._tpath(DB, CFG["schema"], CFG["table"], CFG["snapshot"]))


def _reuse(make):
    root, s = world()
    dev_cycle(s, "1")
    held, keep = _held(root, s), model.synthetic
    model.synthetic = lambda n, seed, start_id=0: make(held.slice((seed - 100) * 1000, 1000), start_id)
    try:
        dev_cycle(s, "2", validate_it=False)
    finally:
        model.synthetic = keep
    return check(s, "2")


def test_holdout_rows_used_as_the_development_sample():                      # probe H2
    out, ok = _reuse(lambda t, start_id: t)
    assert failed(out, "shares no applicant_id") and not ok["replicated"], out


def test_holdout_rows_renumbered_as_the_development_sample():
    import pyarrow as pa
    out, ok = _reuse(lambda t, start_id: t.set_column(t.column_names.index("applicant_id"), "applicant_id",
                                                      pa.array(range(start_id, start_id + t.num_rows), pa.int64())))
    assert failed(out, "identical in every other column") and not ok["replicated"], out


def test_holdout_use_is_reported():
    root, s = world()
    dev_cycle(s, "1")
    out, ok = dev_cycle(s, "2")
    assert clean(ok) and ok["holdout_named_by_earlier_filed_developments"] == ["1"] and ok["holdout"]["earlier_users"] == ["1"], out
    assert control.jload(s[VAL], B, f"validation/{M}/2.json")["holdout"]["earlier_users"] == ["1"]


# ------------------------------------------------------------------ P6: listings and metadata
def test_listing_another_store_beside_a_table_query():                       # probe L1
    root, s = world()
    real = s[DEV].read_table
    def rt(*a, **k):
        s[DEV].list_keys(B, ""); return real(*a, **k)
    s[DEV].read_table = rt
    dev_cycle(s, "1", validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "no object listings"), out


def test_metadata_read_of_an_unnamed_object():                               # probe L2
    root, s = world()
    def meta(s):
        v, _ = s[DEV].put_object(B, SIDE, b"a,b\n1,2\n")
        s[DEV].head_object(B, SIDE, v)
    dev_cycle(s, "1", during=meta, validate_it=False)
    out, ok = check(s, "1")
    assert failed(out, "no object metadata read") and "bureau" in str(out), out


# ------------------------------------------------------------------ N30, N31
def test_attribution_counts_add_up():                                        # N30: the line said 1 where the ledger held 5
    root, s = world()
    dev_cycle(s, "1", validate_it=False)
    open_session(s[INV], B, M, "1")                         # validated with no seal after it, so the validator's reads
    out, ok, _ = validate(s[VAL], s[DEV], B, M, "1", try_alter=False)      # sit in the segment development 2 opens in
    file_outcome(s[VAL], B, M, "1", ok)
    dev_cycle(s, "2", validate_it=False)
    out, ok = check(s, "2")
    line = next(t for m, t in out if t.startswith("attributed: "))
    total = int(next(t for m, t in out if " data reads from " in t).split(" data reads")[0])
    counts = {k.rsplit(" ", 1)[0]: int(k.rsplit(" ", 1)[1]) for k in line[len("attributed: "):].split(", ")}
    assert sum(counts.values()) == total and counts.get("validation session", 0) >= 5, (line, total)


def test_export_holds_everything_needed_to_repeat_the_validation():          # N31
    root, s = world()
    dev_cycle(s, "1", validate_it=False)
    checkpoint(s[INV], s[DEV], B)
    open_session(s[INV], B, M, "1")
    d = tempfile.mkdtemp()
    out, ok, _ = validate(s[VAL], s[DEV], B, M, "1", try_alter=False, export_dir=d)
    names = sorted(os.path.relpath(os.path.join(a, f), d) for a, _, fs in os.walk(d) for f in fs)
    assert "code/filed-code.py" in names and "validation-output.txt" in names and "model-record.json" in names, names
    assert sum(n.startswith("data/development") for n in names) == 3 and sum(n.startswith("data/holdout") for n in names) == 1, names


def test_clock_never_runs_backwards():
    seen = [store.now() for _ in range(2000)]
    assert all(a <= b for a, b in zip(seen, seen[1:]))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)

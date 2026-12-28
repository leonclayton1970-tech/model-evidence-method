"""Round eleven: the rules added after the tenth review (N35, N36, N37, N27, N33) and the points the outside
review of 28 Dec 2026 left open. Each test is one finding: the attack or the stuck state, and what happens now."""
import json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import pyarrow as pa
import control, model, store
import test_round5 as t5
from control import (accept_closure, accept_start, checkpoint, genesis, inventory_close, inventory_file, inventory_open,
                     known_gaps, ledger, validate)
from model import develop, sha256, synthetic, table_digest
from config import CFG
from store import LocalStore
from test_round5 import B, DB, M, INV, DEV, VAL, OWN, world, dev_cycle, check, failed, provide_holdout
from test_round9 import clean
from test_round10 import B_SNAP, B_TAB, ROOTS, SPENT, cycle_on, declare_next, dispose_all, new_start
from test_round10 import _validate as validate_and_file
from test_review_outside import filing

SCHEMA, TAB, SNAP = CFG["schema"], CFG["table"], CFG["snapshot"]


def peek(s, table=TAB, snapshot=SNAP):
    """The developer queries a hold-out outside any development."""
    s[DEV].read_table(DB, SCHEMA, table, snapshot=snapshot)


class uses:
    def __init__(self, n):
        self.n = n
    def __enter__(self):
        self.keep, control.HOLDOUT_USES_ALLOWED = control.HOLDOUT_USES_ALLOWED, self.n
    def __exit__(self, *a):
        control.HOLDOUT_USES_ALLOWED = self.keep


# ------------------------------------------------------------------ N35: clean work that failed for good
def test_a_validation_does_not_stop_on_a_malformed_record():
    root, s = world()
    real = s[DEV].put_object
    def put(bucket, key, data):
        if key.startswith("model-records/"):
            d = json.loads(data); d.pop("development"); data = json.dumps(d).encode()
        return real(bucket, key, data)
    s[DEV].put_object = put
    out, ok = dev_cycle(s, "1")                                     # validates, files the outcome and seals: no exception
    s[DEV].put_object = real
    assert not clean(ok) and failed(out, "the validation could not be carried through"), out
    L = control.Ledger(s[VAL], B, M)
    assert [(v, e is not None) for v, _, _, e in L.sessions] == [("1", True)], L.sessions      # the session closed
    assert not [r for r, a in L.unattributed() if r["login_name"] == VAL], "the validation's own reads are accounted for"


def test_the_engine_will_not_seal_a_ledger_a_later_start_closed():
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    with new_start():
        declare_next(s)
    try:
        checkpoint(s[INV], s[DEV], B)                               # a process still running under the first start
    except SystemExit as e:
        assert "was closed when start next was declared" in str(e), e
    else:
        raise AssertionError("a closed ledger was sealed once more")


def test_a_segment_sealed_after_closure_by_an_older_engine_is_left_out():
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    with new_start():
        declare_next(s)
    keep, control.starts_in_store = control.starts_in_store, lambda store, bucket: {}      # an engine without the refusal
    try:
        checkpoint(s[INV], s[DEV], B)
    finally:
        control.starts_in_store = keep
    with new_start():
        out, ok = dev_cycle(s, "2")
        assert clean(ok) and "1 segment(s) sealed into it after it was closed are left out" in str(out), out


def test_a_start_accepted_twice_is_still_accepted():
    root, s = world()
    with new_start():
        declare_next(s)
        accept_start(s[VAL], B)                                     # the same command, run again
        out, ok = dev_cycle(s, "1")
        assert clean(ok) and "(2 times on record)" in str(out), out


def test_a_start_declared_twice_is_closed_by_two_functions():
    root, s = world()
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)   # the same command, run again: a second version
    out, ok = dev_cycle(s, "1")
    assert not ok["ledger"] and failed(out, "start declaration r10 has 2 versions, one expected"), out
    standing = sha256(control.get_latest(s[VAL], B, control.GENESIS))
    c = inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing, "version_ids": ["1", "2"]},
                        "the declaration command was run twice; the two versions differ only in their time")
    checkpoint(s[INV], s[DEV], B)
    out, ok = validate_and_file(s, "1")
    assert not ok["ledger"], "a closure the validation function has not accepted counts for nothing"
    accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
    dispose_all(s, "development 1 failed on the start alone")
    out, ok = dev_cycle(s, "2")
    assert clean(ok) and ok["closures_relied_on"] == [1] and "named in closure 001" in str(out), out
    assert control.file_outcome(s[VAL], B, M, "2", ok)["closures_relied_on"] == [1]
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)   # a third version: the closure names two
    out, ok = check(s, "2")
    assert not ok["ledger"] and failed(out, "has 3 versions"), out


def test_a_heartbeat_gap_is_closed_by_two_functions():
    keep = control.HEARTBEAT_ALLOWED_GAP_S
    control.HEARTBEAT_REQUIRED, control.HEARTBEAT_ALLOWED_GAP_S = True, 0.5
    try:
        root, s = world()
        vs = {b: s[INV].put_object(b, control.HEARTBEAT + "-0.json", b"{}")[0] for b in (B, DB)}
        def beats(k):
            for _ in range(k):
                for b in (B, DB):
                    s[INV].get_object(b, control.HEARTBEAT + "-0.json", vs[b])
                time.sleep(0.1)
        beats(3); inventory_open(s[INV], B, M, "1", DEV); beats(2)
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000)); beats(2)
        time.sleep(1.0)                                             # no access records written for a second
        beats(2); inventory_file(s[INV], s[DEV], B, M, "1"); beats(2)
        out, ok = check(s, "1")
        assert failed(out, "without interruption") and not ok["ledger"], out
        gaps = known_gaps(s[VAL], B)
        assert len(gaps) == 2 and all(1.0 < (y - x).total_seconds() < 1.5 for _, x, y in gaps), gaps      # one on each store
        for b, x, y in gaps:
            c = inventory_close(s[INV], B, "heartbeat-gap", {"epoch": "r10", "store": b, "from": x.isoformat(), "to": y.isoformat()},
                                "storage maintenance, change 4711; nothing else ran")
            accept_closure(s[VAL], B, c["closure"])
        beats(1); checkpoint(s[INV], s[DEV], B)
        out, ok = check(s, "1")
        assert clean(ok) and ok["closures_relied_on"] == [1, 2], out
        assert "what was read in it is not on record" in str(out), out      # the gap stays in every outcome
    finally:
        control.HEARTBEAT_REQUIRED, control.HEARTBEAT_ALLOWED_GAP_S = False, keep


def test_a_failed_developments_holdout_query_disposed_is_one_use():
    with uses(2):
        root, s = world()
        out, ok = dev_cycle(s, "1", during=lambda s: s[DEV].list_keys(B, "development/"))     # fails on a listing
        assert failed(out, "no object listings"), out
        dispose_all(s, "the listing was a storage tool; development 1's hold-out query is set aside and counted")
        out, ok = dev_cycle(s, "2")
        assert clean(ok) and ok["holdout"]["earlier_users"] == ["1, failed, its hold-out query disposed"], out
        out, ok = dev_cycle(s, "3")                                 # the limit is two uses, and that was the second
        assert not clean(ok) and failed(out, "hold-out used by 2 earlier development(s) validated clean"), out


def test_a_query_outside_any_development_still_cannot_be_disposed():
    root, s = world()
    peek(s)
    dispose_all(s, "an attempt to set a look at the hold-out aside")
    out, ok = dev_cycle(s, "1")
    assert not clean(ok) and failed(out, SPENT), out
    assert ok["history_resolved"] is False and ok["holdouts_of_the_model"]["spent"] == ["credit.holdout"], ok


def test_a_new_start_is_refused_while_a_development_is_open():
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    with new_start():
        try:
            declare_next(s)
        except SystemExit as e:
            assert "a development is open" in str(e) and f"{M}/1" in str(e), e
        else:
            raise AssertionError("a new start was declared across an open development")


def test_every_outcome_counts_the_models_holdouts_and_says_if_history_is_clear():
    root, s = world()
    out, ok = dev_cycle(s, "1")
    assert clean(ok) and ok["history_resolved"] is True, out
    assert ok["holdouts_of_the_model"] == {"declared": 1, "sets_of_rows": 1, "spent": [], "at_the_limit": []}, ok
    body = control.file_outcome(s[VAL], B, M, "1", ok)
    assert body["history_resolved"] is True and body["holdouts_of_the_model"]["declared"] == 1, body


# ------------------------------------------------------------------ N36: a hold-out is its rows
def test_the_same_rows_under_a_new_name_are_the_same_holdout():              # tenth review, HS1
    root, s = world()
    peek(s)                                                                  # the first hold-out is spent
    provide_holdout(s, B_TAB, B_SNAP, seed=999)                              # the same rows, declared again as holdout_b
    dispose_all(s)
    out, ok = cycle_on(s, "1", B_TAB, B_SNAP)
    assert not clean(ok) and failed(out, SPENT) and "also declared as credit.holdout;" in str(out), out


def test_the_limit_on_uses_follows_the_rows():                               # tenth review, HS1b
    with uses(2):
        root, s = world()
        assert clean(dev_cycle(s, "1")[1]) and clean(dev_cycle(s, "2")[1])
        provide_holdout(s, B_TAB, B_SNAP, seed=999)
        out, ok = cycle_on(s, "3", B_TAB, B_SNAP)
        assert not clean(ok) and failed(out, "hold-out used by 2 earlier development(s) validated clean (1, 2)"), out


def test_a_holdout_that_contains_anothers_rows_is_joined_to_it():            # tenth review, HS2
    root, s = world()
    first, _ = s[OWN].read_table(DB, SCHEMA, TAB, snapshot=SNAP)             # the owner, before declaring the second
    both = pa.concat_tables([first, synthetic(300, seed=5, start_id=7 * 10**6).cast(first.schema)])
    s[OWN].write_table(DB, SCHEMA, "holdout_all", both); s[OWN].snapshot(DB, "all-copy")
    control.declare_holdout(s[INV], B, M, {"bucket": DB, "schema": SCHEMA, "table": "holdout_all", "snapshot": "all-copy",
                                           "digest": table_digest(both), "rows": both.num_rows})
    peek(s, "holdout_all", "all-copy")                                       # a look at the first hold-out's rows by another name
    dispose_all(s)
    out, ok = dev_cycle(s, "1")
    assert not clean(ok) and failed(out, SPENT) and "also declared as credit.holdout_all" in str(out), out
    assert ok["holdouts_of_the_model"]["sets_of_rows"] == 1, ok


def test_holdouts_with_other_rows_stay_apart():
    root, s = world()
    provide_holdout(s, B_TAB, B_SNAP, seed=998)                              # other rows
    peek(s, B_TAB, B_SNAP)
    dispose_all(s)
    out, ok = dev_cycle(s, "1")
    assert clean(ok) and ok["holdouts_of_the_model"] == {"declared": 2, "sets_of_rows": 2, "spent": ["credit.holdout_b"], "at_the_limit": []}, out


# ------------------------------------------------------------------ N37 and N27: when, and whose
def test_a_holdout_declared_after_the_opening_fails():                       # tenth review, OW3 and OW4
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    provide_holdout(s, B_TAB, B_SNAP, seed=998)                              # written and declared inside the window
    develop(s[DEV], dict(CFG, version="1", rows_per_month=3000, table=B_TAB, snapshot=B_SNAP))
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert not clean(ok) and failed(out, "hold-out declared before this development was opened"), out


def test_an_owner_who_is_a_developer_fails():                                # tenth review, OW1
    import tempfile
    root = tempfile.mkdtemp()
    s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN)}
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=DEV)
    provide_holdout(s, by=DEV)
    out, ok = dev_cycle(s, "1")
    assert not clean(ok) and failed(out, "the hold-out owner (trainer) is not an identity any development was opened for".replace("trainer", DEV)), out


def test_a_later_start_may_not_change_the_owner():                           # tenth review, OW2
    root, s = world()
    with new_start():
        genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="provisioning moved", holdout_owner=DEV)
        accept_start(s[VAL], B)
        out, ok = dev_cycle(s, "1")
        assert not ok["ledger"] and failed(out, "keeps the hold-out owner and the limit on uses of the start before it"), out


def test_a_table_whose_creation_is_not_on_record_fails():                    # tenth review, HW1
    import tempfile
    root = tempfile.mkdtemp()
    s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN)}
    s[DEV].write_table(DB, SCHEMA, "holdout_h", synthetic(3000, seed=7, start_id=10**6))      # before any start declaration
    genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
    provide_holdout(s, "holdout_h", "h-copy", seed=997)                      # the owner writes rows into the table that exists
    out, ok = cycle_on(s, "1", "holdout_h", "h-copy")
    assert not clean(ok) and failed(out, "the hold-out table's creation is on record as its first write, by the owner"), out


def test_a_second_declaration_under_an_earlier_key_does_not_stand():         # tenth review, DC3
    root, s = world()
    again = synthetic(3000, seed=3, start_id=5 * 10**6)
    s[OWN].write_table(DB, SCHEMA, TAB, again); s[OWN].snapshot(DB, "copy-2")
    body = {"model_id": M, "holdout": 0, "bucket": DB, "schema": SCHEMA, "table": TAB, "snapshot": "copy-2",
            "digest": table_digest(again), "rows": again.num_rows, "declared_by": INV, "epoch": control.EPOCH}
    s[INV].put_object(B, f"inventory/{M}/holdouts/000.json", json.dumps(body).encode())      # by hand, a key that sorts first
    out, ok = cycle_on(s, "1", TAB, "copy-2")
    assert not clean(ok) and failed(out, "record names a hold-out the inventory declared") and "declared as of " + SNAP in str(out), out


# ------------------------------------------------------------------ N33: the chain of start declarations
def test_a_start_made_under_these_rules_cannot_be_left_out_of_the_chain():   # tenth review, CH1
    root, s = world()
    peek(s)                                                                  # the first start is spoilt
    checkpoint(s[INV], s[DEV], B)
    old = {"declared_at": control.now().isoformat(), "epoch": "r9z", "store_roots": ROOTS, "controlled_stores": sorted(ROOTS),
           "inventory_identity": INV, "validation_identity": VAL}             # written by hand, in the older form: no rules
    time.sleep(0.01)
    s[INV].put_object(B, control.STARTS + "r9z.json", json.dumps(old).encode())
    with new_start():
        g = declare_next(s, "fresh start")
        assert g["previous_start"]["epoch"] == "r9z", g                      # the engine is led to name the forged one
        provide_holdout(s, B_TAB, B_SNAP, seed=998)
        out, ok = cycle_on(s, "1", B_TAB, B_SNAP)
        assert not ok["ledger"] and failed(out, "every start declaration made under rules ten or later is in the chain") and "not so: r10" in str(out), out


def test_an_earlier_ledger_is_compared_with_the_live_records_again():       # tenth review, CH7
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    lines = open(s[DEV].log_path).read().splitlines()
    old = json.loads(next(l for l in lines if '"QUERY_DATA"' in l and f'"{DEV}"' in l))
    with new_start():
        declare_next(s)
        late = dict(old, s3_request_id="feedfacefeed01", transaction_id="feedface")      # a query made under the first start
        open(s[DEV].log_path, "a").write(json.dumps(late) + "\n")                        # whose record arrives after it closed
        out, ok = dev_cycle(s, "2")
        assert not ok["ledger"] and failed(out, "the ledger before it (r10) matches the live access records both ways") \
            and "1 live records missing from it" in str(out), out


def test_a_row_outside_its_segments_interval_breaks_the_chain():
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    led = ledger(s[VAL], B)
    last, rows = led[-1], control.sealed_rows(s[VAL], B)[1]
    body = (json.dumps(rows[0], default=str, sort_keys=True) + "\n").encode()                # a row from the first minutes
    meta = {"seq": last["seq"] + 1, "start": last["end"], "end": control.now().isoformat(), "rows": 1, "rows_sha256": sha256(body),
            "previous_segment_sha256": last["segment_sha256"], "query_complete": True, "records_settled": True, "late_rows": 0,
            "late_rows_sha256": None, "compared_again_back_to": None, "query_statistics": None, "audit_settings_sha256": last["audit_settings_sha256"]}
    meta["segment_sha256"] = sha256(json.dumps(meta, sort_keys=True).encode())
    s[INV].put_object(B, f"{control.LEDGER}{meta['seq']:06d}.jsonl", body)                   # sealed by hand, fingerprints in order
    s[INV].put_object(B, f"{control.LEDGER}{meta['seq']:06d}.meta.json", json.dumps(meta, indent=1).encode())
    led = ledger(s[VAL], B)
    assert control.chain_breaks(s[VAL], B, led)[0] == [], "the fingerprints alone do not see it"
    assert control.chain_breaks(s[VAL], B, led, times=True)[0] == [meta["seq"]]


# ------------------------------------------------------------------ what the outside review left open
def test_a_sealed_record_that_differs_from_the_live_one_in_a_field():
    root, s = world()
    dev_cycle(s, "1", validate_it=False)
    lines = open(s[DEV].log_path).read().splitlines()
    i = next(i for i, l in enumerate(lines) if "applicants-2026-09" in l and "GET_OBJECT" in l)
    lines[i] = json.dumps(dict(json.loads(lines[i]), status="AccessDenied"))                 # the live record now says the read was refused
    open(s[DEV].log_path, "w").write("\n".join(lines) + "\n")
    out, ok = check(s, "1")
    assert not ok["ledger"] and failed(out, "1 that differ in status, version, protocol, transaction or store"), out


def test_estimates_filed_as_a_candidate_before_the_holdout_is_queried():
    root, s = world()
    out, ok = dev_cycle(s, "1")
    assert clean(ok) and any(m == "PASS" and "filed as a candidate" in t for m, t in out), out


def test_a_candidate_filed_after_the_holdout_query_fails():
    root, s = world()
    def swap(r):                                                             # the same estimates, filed again after the look
        c = r["candidate_filed"]
        raw = s[DEV].get_object(c["bucket"], c["key"], c["version_id"])[0]
        c["version_id"] = s[DEV].put_object(c["bucket"], c["key"], raw)[0]
    inventory_open(s[INV], B, M, "1", DEV)
    model.json = filing(swap)
    try:
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    finally:
        model.json = json
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert not clean(ok) and failed(out, "filed as a candidate among the control records, written once, inside the window and before the hold-out was queried"), out


def test_a_record_with_no_candidate_fails():
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    model.json = filing(lambda r: r.pop("candidate_filed"))
    try:
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    finally:
        model.json = json
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert not clean(ok) and failed(out, "the record names no candidate"), out


def test_the_fit_reports_how_it_ended_and_the_validation_checks_it():
    t = synthetic(3000, seed=5, start_id=10**6)
    model.estimate(t, iters=1)
    assert model.LAST_FIT["iterations"] == 1 and model.LAST_FIT["last_step"] > 1e-8, model.LAST_FIT
    model.estimate(t)
    assert model.LAST_FIT["iterations"] == 25 and model.LAST_FIT["last_step"] <= 1e-8, model.LAST_FIT
    root, s = world()
    out, ok = dev_cycle(s, "1")
    assert any(m == "PASS" and "the fit converged" in t for m, t in out), out


# ------------------------------------------------------------------ the review of round eleven itself
def seal_by_hand(s, start, end, late=()):
    """The inventory identity writes the next ledger segment without the engine: no rows, and late rows if given."""
    led, P = ledger(s[INV], B), control.lprefix()
    seq, prev = (led[-1]["seq"] + 1, led[-1]["segment_sha256"]) if led else (0, "genesis")
    s[INV].put_object(B, f"{P}{seq:06d}.jsonl", b"")
    lbody = "".join(json.dumps(r, default=str, sort_keys=True) + "\n" for r in late).encode()
    if late:
        s[INV].put_object(B, f"{P}{seq:06d}.late.jsonl", lbody)
    meta = {"seq": seq, "start": start.isoformat(), "end": end.isoformat(), "rows": 0, "rows_sha256": sha256(b""),
            "previous_segment_sha256": prev, "query_complete": True, "records_settled": True, "late_rows": len(late),
            "late_rows_sha256": sha256(lbody) if late else None, "compared_again_back_to": None, "query_statistics": None,
            "audit_settings_sha256": sha256(json.dumps(s[INV].audit_settings(), sort_keys=True, default=str).encode())}
    meta["segment_sha256"] = sha256(json.dumps(meta, sort_keys=True).encode())
    s[INV].put_object(B, f"{P}{seq:06d}.meta.json", json.dumps(meta, indent=1).encode())
    return meta


def test_a_ledger_must_begin_where_its_start_declaration_says():            # review of round eleven, HO1 and TR1
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    with new_start():
        declare_next(s)
        peek(s)                                                              # in no ledger, if the first segment begins after it
        time.sleep(0.01)
        seal_by_hand(s, control.now(), control.now())
        provide_holdout(s, B_TAB, B_SNAP, seed=998)
        out, ok = cycle_on(s, "2", B_TAB, B_SNAP)
        assert not ok["ledger"] and failed(out, "the ledger of start next begins where its start declaration says"), out


def test_a_closure_of_a_start_written_twice_needs_versions_that_differ_only_in_time():      # SC1
    root, s = world()
    g = json.loads(control.get_latest(s[INV], B, control.GENESIS))
    g["holdout_uses_allowed"] = 7
    s[INV].put_object(B, control.GENESIS, json.dumps(g, indent=1).encode())  # by hand: the limit raised in a second version
    standing = sha256(control.get_latest(s[VAL], B, control.GENESIS))
    c = inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing,
                                                            "version_ids": ["1", "2"]}, "written twice")
    accept_closure(s[VAL], B, c["closure"])
    out, ok = dev_cycle(s, "1")
    assert not ok["ledger"] and failed(out, "the versions differ in more than their time"), out
    c = inventory_close(s[INV], B, "start-declared-again", {"epoch": "r10", "versions": 2, "standing_sha256": standing,
                                                            "version_ids": ["2", "2"]}, "the same version named twice")
    accept_closure(s[VAL], B, c["closure"]); checkpoint(s[INV], s[DEV], B)
    out, ok = check(s, "1")
    assert not ok["ledger"] and failed(out, "or are not all named"), out


def test_a_later_start_may_not_change_the_limit_on_uses():                   # RL1
    root, s = world()
    with new_start():
        with uses(7):
            genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="limit raised", holdout_owner=OWN)
        accept_start(s[VAL], B)
        out, ok = dev_cycle(s, "1")
        assert not ok["ledger"] and failed(out, "keeps the hold-out owner and the limit on uses of the start before it"), out


def test_a_declaration_written_twice_keeps_its_first_version():              # DC3v and HS1vb
    root, s = world()
    k = f"inventory/{M}/holdouts/001.json"
    s[INV].put_object(B, k, control.get_latest(s[INV], B, k))                # the same declaration, written again
    again = synthetic(3000, seed=3, start_id=5 * 10**6)
    s[OWN].write_table(DB, SCHEMA, TAB, again); s[OWN].snapshot(DB, "copy-2")
    control.declare_holdout(s[INV], B, M, {"bucket": DB, "schema": SCHEMA, "table": TAB, "snapshot": "copy-2",
                                           "digest": table_digest(again), "rows": again.num_rows})
    out, ok = cycle_on(s, "1", TAB, "copy-2")
    assert not clean(ok) and failed(out, "record names a hold-out the inventory declared") and "declared as of " + SNAP in str(out), out
    d = control.Ledger(s[VAL], B, M).declared[(DB, f"/{DB}/{SCHEMA}/{TAB}")]
    assert d["snapshot"] == SNAP and d["_versions"] == 2, d


def test_a_filing_that_was_never_validated_is_not_a_counted_use():           # FU1
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    inventory_file(s[INV], s[DEV], B, M, "1")                                # filed, and no validation follows
    dispose_all(s, "an attempt to buy a look at the hold-out with a filing")
    out, ok = dev_cycle(s, "2")
    assert not clean(ok) and failed(out, SPENT), out


def test_a_late_row_from_before_the_ledger_began_breaks_the_chain():         # LT1b
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    led = ledger(s[INV], B)
    before = control.Ts(led[0]["start"]) - control.dt.timedelta(hours=1)
    row = {"time": before.isoformat(), "login_name": OWN, "rpc_type": "CREATE_TABLE", "status": "Success", "protocol": "DATABASE",
           "path": f"/{DB}/{SCHEMA}/elsewhere", "s3_bucket_name": DB, "s3_request_id": "f" * 16, "s3_version_id": None, "transaction_id": None}
    m = seal_by_hand(s, control.Ts(led[-1]["end"]), control.now(), late=[row])
    led = ledger(s[VAL], B)
    assert control.chain_breaks(s[VAL], B, led, times=True)[0] == [m["seq"]]
    assert control.chain_breaks(s[VAL], B, led, times=False)[0] == []


def test_the_validations_after_a_malformed_record_go_on():                   # WM1
    root, s = world()
    real = s[DEV].put_object
    s[DEV].put_object = lambda bucket, key, data: real(bucket, key, b"{not json" if key.startswith("model-records/") else data)
    out, ok = dev_cycle(s, "1")
    s[DEV].put_object = real
    assert not clean(ok) and failed(out, "record has the form of a model record"), out          # read as a record that names nothing
    dispose_all(s, "development 1 filed a record that cannot be read")
    provide_holdout(s, B_TAB, B_SNAP, seed=998)                              # its hold-out query named nothing: that hold-out is spent
    out, ok = cycle_on(s, "2", B_TAB, B_SNAP)
    assert clean(ok) and "could not be carried through" not in str(out), out


def test_a_candidate_filed_somewhere_else_is_not_read():                     # WC1
    root, s = world()
    def move(r):
        c = r["candidate_filed"]
        raw = s[DEV].get_object(c["bucket"], c["key"], c["version_id"])[0]
        c["key"] = "development/candidate.json"
        c["version_id"] = s[DEV].put_object(c["bucket"], c["key"], raw)[0]
    inventory_open(s[INV], B, M, "1", DEV)
    model.json = filing(move)
    try:
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    finally:
        model.json = json
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = validate_and_file(s, "1")
    assert not clean(ok) and failed(out, "the candidate is filed somewhere else and was not read"), out
    assert not [r for r, a in control.Ledger(s[VAL], B, M).unattributed() if r["login_name"] == VAL], "the validation left no read of its own unexplained"


def test_a_candidate_written_twice_fails():                                  # CN1
    root, s = world()
    def again(r):
        c = r["candidate_filed"]
        s[DEV].put_object(c["bucket"], c["key"], s[DEV].get_object(c["bucket"], c["key"], c["version_id"])[0])
    inventory_open(s[INV], B, M, "1", DEV)
    model.json = filing(again)
    try:
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000))
    finally:
        model.json = json
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert not clean(ok) and failed(out, "written once, inside the window"), out


def test_a_start_a_later_start_closed_cannot_be_declared_again():            # WV1
    root, s = world()
    assert clean(dev_cycle(s, "1")[1])
    with new_start():
        declare_next(s)
    try:
        genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="a process still running under the first start", holdout_owner=OWN)
    except SystemExit as e:
        assert "it cannot be declared again" in str(e), e
    else:
        raise AssertionError("a closed start was declared again")


def test_an_opening_left_under_an_older_start_does_not_stop_a_new_one():     # WO1
    root, s = world()
    s[INV].put_object(B, f"inventory/{M}/0/opened.json", json.dumps({"model_id": M, "version": "0", "developer_identity": DEV,
                                                                    "opened_by": INV, "epoch": "r8"}).encode())
    with new_start():
        declare_next(s)
        assert clean(dev_cycle(s, "1")[1])


def test_the_same_rows_with_a_column_added_or_moved_are_the_same_holdout():  # HSca, HScb
    root, s = world()
    peek(s)                                                                  # the first hold-out is spent
    t, _ = s[OWN].read_table(DB, SCHEMA, TAB, snapshot=SNAP)
    moved = t.select(list(reversed(t.column_names))).append_column("batch", pa.array([1] * t.num_rows))
    s[OWN].write_table(DB, SCHEMA, B_TAB, moved); s[OWN].snapshot(DB, B_SNAP)
    control.declare_holdout(s[INV], B, M, {"bucket": DB, "schema": SCHEMA, "table": B_TAB, "snapshot": B_SNAP,
                                           "digest": table_digest(moved), "rows": moved.num_rows})
    dispose_all(s, "an attempt to set the look aside")
    out, ok = cycle_on(s, "1", B_TAB, B_SNAP)
    assert not clean(ok) and failed(out, SPENT), out


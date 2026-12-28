"""The checker must fail when it should: altered data, a read not named in the record, a swapped record."""
import os, shutil, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
from model import develop, synthetic, validate
from config import CFG
from store import LocalStore


def setup(undisclosed=None, early_read=False, other_store=False, before_filing=None):
    from model import inventory_open, inventory_file
    root = tempfile.mkdtemp()
    dev, inv = LocalStore(root, login="model-developer"), LocalStore(root, login="model-inventory")
    dev.write_table(CFG["db_bucket"], CFG["schema"], CFG["table"], synthetic(3000, seed=999, start_id=10**6))
    dev.snapshot(CFG["db_bucket"], CFG["snapshot"])
    dev.put_object("other-store", "side/extra.csv", b"a,b\n1,2\n")
    inventory_open(inv, CFG, dev.login, [CFG["dev_bucket"], CFG["db_bucket"]])
    if early_read:      # hold-out read after the open, before the extracts exist (round 2 finding)
        dev.read_table(CFG["db_bucket"], CFG["schema"], CFG["table"], snapshot=CFG["snapshot"])
    if other_store:     # a read of a store outside the development stores (round 2 regression N1)
        dev.get_object("other-store", "side/extra.csv", "1")
    e = develop(dev, dict(CFG, rows_per_month=4000))
    if before_filing:
        before_filing(dev, e)
    inventory_file(inv, dev, CFG)
    return root, dev, e


def run(root, dev, loc=None):
    ok, f, e, rows, rep, comp = validate(LocalStore(root, login="validator"), CFG["model_id"], CFG["version"],
                                         CFG["dev_bucket"], "model-inventory", access_store=dev)
    return ok, f, e, rows


def test_clean():
    root, dev, e = setup()
    ok, f, _, _ = run(root, dev, e["record_location"])
    assert ok, f
    shutil.rmtree(root)


def test_altered_object():
    root, dev, e = setup()
    d = e["data_used_in_development"][0]
    p = os.path.join(root, "objects", d["bucket"], d["key"], d["version_id"])
    b = bytearray(open(p, "rb").read()); b[-3] = ord("9") if b[-3] != ord("9") else ord("8")
    open(p, "wb").write(bytes(b))
    ok, f, _, _ = run(root, dev, e["record_location"])
    assert not ok and any(m == "FAIL" and "unchanged" in t for m, t in f)


def test_altered_snapshot():
    root, dev, e = setup()
    p = dev._tpath(CFG["db_bucket"], CFG["schema"], CFG["table"], CFG["snapshot"])
    lines = open(p).read().splitlines(); open(p, "w").write("\n".join(lines[:-1]) + "\n")
    ok, f, _, _ = run(root, dev, e["record_location"])
    assert not ok and any(m == "FAIL" and "hold-out table" in t for m, t in f)


def _extra_read(path, version, rid, login="model-developer"):
    import json

    def hook(dev, e):
        # a read made during development (timestamped at its start), present when the inventory files
        row = {"time": e["development"]["started"], "login_name": login, "protocol": "S3", "rpc_type": "GET_OBJECT",
               "status": "Success", "path": path, "s3_version_id": version, "s3_bucket_name": path.split("/")[1],
               "s3_request_id": rid}
        open(dev.log_path, "a").write(json.dumps(row) + "\n")
    return hook


def test_unnamed_read_during_development():
    root, dev, e = setup(before_filing=_extra_read("/evid-dev/other/leaked.csv", "77", "x"))
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "leaked.csv" in t for m, t in f)


def test_read_of_other_object_with_same_version_id():
    root, dev, e = setup(before_filing=_extra_read("/evid-dev/other/leaked.csv", "1", "x"))
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "leaked.csv" in t for m, t in f)


def test_appended_after_sealing():
    root, dev, e = setup()
    import json
    rows = [json.loads(l) for l in open(dev.log_path)]
    extra = dict(rows[5], rpc_type="GET_OBJECT", path="/evid-dev/other/late.csv", s3_request_id="feedface")
    open(dev.log_path, "a").write(json.dumps(extra) + "\n")
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "missing from the seal" in t and " 0 missing" not in t for m, t in f)


def test_record_replaced_after_filing():
    root, dev, e = setup()
    loc = e["record_location"]
    dev.put_object(loc["bucket"], loc["key"], b'{"tampered": true}')     # a later version of the record
    ok, f, _, _ = run(root, dev)
    assert ok, f        # the inventory names the filed version, so a later version is ignored


def test_early_read_of_holdout():
    root, dev, e = setup(early_read=True)
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "not named" in t and "0 not named" not in t for m, t in f)


def test_read_of_another_store():
    root, dev, e = setup(other_store=True)
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "other-store" in t for m, t in f)


def test_developer_forges_inventory():
    root, dev, e = setup()
    assert dev.put_object(CFG["dev_bucket"], f"inventory/{CFG['model_id']}/{CFG['version']}/filed.json", b"{}")[0] is None


def test_sealed_evidence_altered():
    root, dev, e = setup()
    p = os.path.join(root, "objects", CFG["dev_bucket"], f"access-evidence/{CFG['model_id']}/{CFG['version']}.jsonl", "1")
    lines = open(p).read().splitlines(); open(p, "w").write("\n".join(lines[:-1]) + "\n")
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "sealed access records intact" in t for m, t in f)


def test_live_records_lost_after_filing():
    root, dev, e = setup()
    open(dev.log_path, "w").write("")        # live access records gone (aged out)
    ok, f, _, _ = run(root, dev)
    assert ok and any(m == "INFO" and "aged out" in t for m, t in f), f


def test_read_by_another_identity():
    root, dev, e = setup(before_filing=_extra_read("/evid-dev/development/x/side.csv", "5", "x", login="someone-else"))
    ok, f, _, _ = run(root, dev)
    assert not ok and any(m == "FAIL" and "someone-else" in t for m, t in f)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)

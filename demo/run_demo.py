"""One whole run on a laptop, start to finish, with the stand-in store in a temporary folder.

    python demo/run_demo.py

Four identities share the store: the model inventory, a developer, independent validation and a hold-out owner.
Under a first start declaration one development validates clean, one fails and one read is never explained.
A second start declaration then names the first, and six more developments show what carries across it.
Each line says what was expected. Every validation's full list of checks is written to demo/output/.
The stand-in store imitates a storage system. Nothing here shows what a real storage system does."""
import json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "engine"))
import control
from control import (accept_disposition, accept_start, checkpoint, declare_holdout, file_outcome, genesis, inventory_dispose,
                     inventory_file, inventory_open, open_session, validate)
from model import develop, synthetic, table_digest
from config import CFG
from store import LocalStore

control.SETTLE_MARGIN_S = 0             # the stand-in writes its access records at once; a real system needs the wait
B, DB, M = CFG["dev_bucket"], CFG["db_bucket"], CFG["model_id"]
INV, DEV, VAL, OWN = "model-inventory", "model-developer", "independent-validator", "holdout-owner"
ROOTS = {B: "/" + B, DB: "/" + DB}
SNAP = "holdout-copy-1"
OUT = os.path.join(HERE, "output")
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
root = tempfile.mkdtemp()
s = {n: LocalStore(root, login=n) for n in (INV, DEV, VAL, OWN)}
LOG = []


def say(text=""):
    print(text, flush=True); LOG.append(text)


def val(v, expect):
    open_session(s[INV], B, M, v)
    out, ok, _ = validate(s[VAL], s[DEV], B, M, v, try_alter=False)
    body = file_outcome(s[VAL], B, M, v, ok)
    passed = all(ok[k] for k in ("replicated", "complete", "ledger"))
    with open(os.path.join(OUT, f"validation-{v}.txt"), "w") as f:
        f.write("".join(f"{m}  {t}\n" for m, t in out) + f"RESULT replicated {ok['replicated']}, complete {ok['complete']}, ledger {ok['ledger']}, history resolved {ok.get('history_resolved')}\n")
    fails = [t.split("\n")[0][:170] for m, t in out if m == "FAIL"]
    say(f"{v:5} {'pass' if passed else 'FAIL'}  expected {expect:4}  {'as expected' if (passed == (expect == 'pass')) else 'NOT AS EXPECTED'}"
        + (f"  relies on dispositions {body['dispositions_relied_on']}" if body["dispositions_relied_on"] else "")
        + ("" if ok.get("history_resolved") else f"  [history not resolved]")
        + "".join(f"\n        FAIL {f}" for f in fails))
    checkpoint(s[INV], s[DEV], B)


def cycle(v, expect, table, snapshot=SNAP, during=None):
    time.sleep(1.2)
    inventory_open(s[INV], B, M, v, DEV)
    if during:
        during()
    develop(s[DEV], dict(CFG, version=v, rows_per_month=3000, table=table, snapshot=snapshot))
    inventory_file(s[INV], s[DEV], B, M, v)
    val(v, expect)


def dispose_all(reason):
    L = control.Ledger(s[INV], B, M)
    n, bad = control.ledger_audit(s[INV], s[DEV], B, M, L=L)
    if L.prior:
        bad = [r for r, a, e in L.prior.outstanding()] + bad
    bad = [r for r in bad if control.rowkey(r) not in L.disposed]
    d = inventory_dispose(s[INV], B, M, bad, reason)
    accept_disposition(s[VAL], B, M, d["disposition"]); checkpoint(s[INV], s[DEV], B)
    say(f"      disposition {d['disposition']} covers {len(bad)} reads: {reason}")


say("== first start declaration")
control.set_epoch("first")
threading.Thread(target=control.heartbeat, args=(LocalStore(root, login=INV), B, 3600), kwargs={"stores": [B, DB]}, daemon=True).start()
time.sleep(1.5)
genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], holdout_owner=OWN)
for i, t in enumerate("abcde"):                         # the hold-out owner writes five hold-outs and one point-in-time copy
    s[OWN].write_table(DB, CFG["schema"], f"holdout_{t}", synthetic(3000, seed=1001 + i, start_id=(1001 + i) * 10**6))
s[OWN].snapshot(DB, SNAP)
for t in "abcde":                                      # reads each copy back and states its fingerprint; the inventory declares it
    x, _ = s[OWN].read_table(DB, CFG["schema"], f"holdout_{t}", snapshot=SNAP)
    declare_holdout(s[INV], B, M, {"bucket": DB, "schema": CFG["schema"], "table": f"holdout_{t}", "snapshot": SNAP,
                                   "digest": table_digest(x), "rows": x.num_rows})
cycle("1.01", "pass", "holdout_a")
cycle("1.02", "FAIL", "holdout_b", during=lambda: s[DEV].list_keys(B, "development/"))      # the developer lists the store
dispose_all("development 1.02 rejected")
time.sleep(1.2)
s[DEV].read_table(DB, CFG["schema"], "holdout_d", snapshot=SNAP)
say("      the developer queries hold-out D outside any development; nothing explains the read")
checkpoint(s[INV], s[DEV], B)

say("\n== second start declaration, naming the first")
control.set_epoch("second")
time.sleep(1.2)
g = genesis(s[INV], B, ROOTS, VAL, acc=s[DEV], reason="the inventory process was moved to another machine", holdout_owner=OWN)
say(f"      it names start {g['previous_start']['epoch']!r} and its ledger of {g['previous_start']['ledger_segments']} segments by fingerprint, and gives a reason")
accept_start(s[VAL], B)
say("      the validation function accepts it")
cycle("2.01", "FAIL", "holdout_b")                     # spent under the first start, and one read is carried over unexplained
dispose_all("the read left unexplained under the first start, and development 2.01, rejected")
cycle("2.02", "pass", "holdout_a")                     # the second use the start declaration allows
cycle("2.03", "FAIL", "holdout_a")                     # a third use
dispose_all("development 2.03 rejected")
cycle("2.04", "FAIL", "holdout_c", snapshot=None,      # the developer adds rows to a hold-out and uses the live table
      during=lambda: s[DEV].write_table(DB, CFG["schema"], "holdout_c", synthetic(3200, seed=4242, start_id=8 * 10**7)))
dispose_all("development 2.04 rejected")
cycle("2.05", "FAIL", "holdout_d")                     # queried outside any development under the first start
dispose_all("development 2.05 rejected")
cycle("2.06", "pass", "holdout_e")                     # a hold-out nobody has read is the way on

L = control.Ledger(s[VAL], B, M)
n, bad = control.ledger_audit(s[VAL], s[DEV], B, M, L=L)
say(f"\nledger audit under the second start: {n} data reads, {len(bad)} not attributable to a clean development, a validation or control")
for key, d in sorted(L.declared.items()):
    users, stray, writes = L.holdout_history(key)
    say(f"  {d['table']:10} writes on record {len(writes)}, used by {[u for e, u, t in users]}, data calls outside a clean development {len(stray)}"
        + (" -> spent" if stray else ""))
for e in ("first", "second"):
    led, rows = control.sealed_rows(s[VAL], B, epoch=e)
    say(f"  ledger of start {e!r}: {len(led)} segments, {len(rows)} access records")
say("\nNOT AS EXPECTED" if any("NOT AS EXPECTED" in l for l in LOG) else "\nall results as expected")
with open(os.path.join(OUT, "summary.txt"), "w") as f:
    f.write("\n".join(LOG) + "\n")
sys.exit(1 if any("NOT AS EXPECTED" in l for l in LOG) else 0)

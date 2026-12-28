"""A small credit model, developed so that independent validation can replicate it.

Wording follows the supervisors' texts, not ours: model development, data used to develop the model,
model inventory entry, independent validation, replicate any parameter estimation
(PRA SS1/23 Principle 3.5(a), https://www.bankofengland.co.uk/-/media/boe/files/prudential-regulation/supervisory-statement/2023/ss123.pdf).

    develop   generates synthetic applicants, writes them, estimates the model, writes the model record
    validate  the validator's side: re-reads the data named in the record, checks it, replicates the
              parameter estimation, accounts for every data access, tries to alter a development object

The model is a logistic regression fitted by iteratively reweighted least squares in float64 on CPU,
so the same data gives the same coefficients to rounding. Data is synthetic: no person is real.
"""
import datetime as dt, hashlib, json, os, platform, sys

import numpy as np
import pyarrow as pa

from store import csv_bytes, from_csv, now

FEATURES = ["income_k", "debt_to_income", "months_at_address", "prior_defaults", "utilisation"]
TARGET = "defaulted"
KEY = "applicant_id"          # identifies one applicant; the hold-out must share none with the development sample
TOL = 1e-9


def norm_rid(v):
    """Request numbers are compared as lowercase hex strings. The store adapter hands them over in that form on
    both sides: as the client received them, and as the access records hold them. Where a storage system keeps
    the number in another form (as int64 on the system tested)
    the adapter converts it, because only the adapter knows which side a value came from. Until the outside
    review of 28 Dec 2026 this function guessed, and read a hex number made only of digits as decimal."""
    return str(v if v is not None else "").strip().lower().removeprefix("0x")


def norm_version(v):
    """On the storage system tested, version IDs count down from 2**64-3; the audit shows them as signed int64 (-3). -1 is unversioned."""
    v = str(v or "")
    return str(int(v) % 2**64) if v.lstrip("-").isdigit() and int(v) < 0 and int(v) != -1 else v


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def table_digest(t):
    """Order-independent fingerprint of a table: rows sorted by applicant_id, then serialised."""
    return sha256(csv_bytes(t.sort_by("applicant_id")))


def synthetic(n, seed, start_id=0):
    r = np.random.default_rng(seed)
    x = {"income_k": r.gamma(4.0, 12.0, n).round(1), "debt_to_income": r.beta(2, 5, n).round(3),
         "months_at_address": r.integers(0, 240, n), "prior_defaults": r.poisson(0.3, n),
         "utilisation": r.beta(2, 3, n).round(3)}
    z = -2.0 - 0.02 * x["income_k"] + 3.0 * x["debt_to_income"] - 0.004 * x["months_at_address"] \
        + 0.9 * x["prior_defaults"] + 1.5 * x["utilisation"]
    y = (r.random(n) < 1 / (1 + np.exp(-z))).astype(np.int8)
    return pa.table({"applicant_id": np.arange(start_id, start_id + n), **x, TARGET: y})


def design(t):
    X = np.column_stack([np.ones(t.num_rows)] + [t[c].to_numpy().astype(np.float64) for c in FEATURES])
    return X, t[TARGET].to_numpy().astype(np.float64)


LAST_FIT = {}       # how the last call of estimate ended, for the record and for the validation


def estimate(t, iters=25):
    X, y = design(t)
    mu, sd = X[:, 1:].mean(0), X[:, 1:].std(0)
    Xs = X.copy(); Xs[:, 1:] = (X[:, 1:] - mu) / sd
    b = np.zeros(X.shape[1])
    for _ in range(iters):
        p = 1 / (1 + np.exp(-Xs @ b))
        w = p * (1 - p)
        step = np.linalg.solve(Xs.T @ (Xs * w[:, None]), Xs.T @ (y - p))
        b = b + step
    LAST_FIT.update(iterations=iters, last_step=float(np.abs(step).max()))      # on the standardised scale
    return {"intercept": float(b[0] - (b[1:] * mu / sd).sum()), **{c: float(b[i + 1] / sd[i]) for i, c in enumerate(FEATURES)}}


def performance(coef, t):
    X, y = design(t)
    s = X @ np.array([coef["intercept"]] + [coef[c] for c in FEATURES])
    # Equal scores share the average of their ranks, so a tie between a defaulter and a non-defaulter counts as
    # half and the figure does not depend on row order (outside review, 28 Dec 2026). With one outcome class only
    # there is nothing to rank and the figure is undefined.
    _, inv, cnt = np.unique(s, return_inverse=True, return_counts=True)
    ranks = (np.cumsum(cnt) - (cnt - 1) / 2)[inv]
    pos = y == 1
    n_pos, n_neg = int(pos.sum()), int((~pos).sum())
    auc = None if n_pos == 0 or n_neg == 0 else round(float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)), 6)
    return {"auc": auc, "rows": int(t.num_rows), "default_rate": round(float(y.mean()), 6)}


def develop(store, cfg):
    """Model development. Returns the model inventory entry, which is also written to the locked bucket."""
    started = now()
    dev_bucket, db_bucket, snap = cfg["dev_bucket"], cfg["db_bucket"], cfg["snapshot"]
    data_used = []
    # Development sample as objects: three monthly extracts, each read back by exact version.
    for i, month in enumerate(cfg["months"]):
        part = synthetic(cfg["rows_per_month"], seed=100 + i, start_id=i * cfg["rows_per_month"])
        key = f"{cfg['prefix']}/applicants-{month}.csv"
        version, _ = store.put_object(dev_bucket, key, csv_bytes(part))
        data, rid = store.get_object(dev_bucket, key, version)      # the one read of this extract used for estimation
        data_used.append({"kind": "object", "bucket": dev_bucket, "key": key, "version_id": version,
                          "sha256": sha256(data), "bytes": len(data), "request_id": rid, "purpose": "development sample",
                          "_data": data})
    dev = pa.concat_tables(from_csv(d.pop("_data")) for d in data_used)
    if os.environ.get("EVID_UNDISCLOSED") == "1":
        # Test case: an extra data source read during development and left out of the record.
        k = f"{cfg['prefix']}-undisclosed/bureau-extract.csv"
        v, _ = store.put_object(dev_bucket, k, csv_bytes(synthetic(500, seed=7, start_id=9 * 10**6)))
        store.get_object(dev_bucket, k, v)
    # The model is finished before the hold-out is looked at: the estimates are filed as a candidate first, so
    # the access records show that write before the hold-out query (outside review, 28 Dec 2026).
    coef, fit = estimate(dev), dict(LAST_FIT)
    cand_key = f"model-candidates/{cfg['model_id']}/{cfg['version']}.json"
    cand = json.dumps({"model_id": cfg["model_id"], "version": cfg["version"], "parameter_estimates": coef, "fit": fit},
                      indent=1, allow_nan=False).encode()
    cand_version, _ = store.put_object(dev_bucket, cand_key, cand)
    # Hold-out sample as a table, read as it stood in a named snapshot.
    held, rid = store.read_table(db_bucket, cfg["schema"], cfg["table"], snapshot=snap)
    data_used.append({"kind": "table", "bucket": db_bucket, "schema": cfg["schema"], "table": cfg["table"],
                      "snapshot": snap, "rows": held.num_rows, "digest": table_digest(held), "request_id": rid,
                      "purpose": "hold-out sample for performance testing"})
    code = open(__file__, "rb").read()
    code_key = f"code/{sha256(code)}/model.py"
    code_version, _ = store.put_object(dev_bucket, code_key, code)      # the code, filed beside the data it ran on
    entry = {
        "model_id": cfg["model_id"], "version": cfg["version"], "model_owner": cfg["model_owner"],
        "intended_use": cfg["intended_use"], "model_tier": cfg["model_tier"],
        "development": {"started": started.isoformat(), "finished": now().isoformat(), "developer_identity": store.login,
                        "method": "logistic regression, IRLS, float64, 25 iterations", "fit": fit, "code_sha256": sha256(code),
                        "code_commit": cfg.get("commit", "uncommitted"), "python": platform.python_version(),
                        "numpy": np.__version__, "pyarrow": pa.__version__},
        "code_filed": {"bucket": dev_bucket, "key": code_key, "version_id": code_version, "sha256": sha256(code)},
        "data_used_in_development": data_used,
        "candidate_filed": {"bucket": dev_bucket, "key": cand_key, "version_id": cand_version, "sha256": sha256(cand)},
        "parameter_estimates": coef,
        "performance": {"development": performance(coef, dev), "hold_out": performance(coef, held)},
    }
    body = json.dumps(entry, indent=1, allow_nan=False).encode()      # a value that is not a number is refused here
    v, _ = store.put_object(dev_bucket, f"{cfg['records_prefix']}/{cfg['model_id']}/{cfg['version']}.json", body)
    entry["record_location"] = {"bucket": dev_bucket, "key": f"{cfg['records_prefix']}/{cfg['model_id']}/{cfg['version']}.json",
                                "version_id": v, "sha256": sha256(body)}
    return entry


INV_PREFIXES = ("inventory/", "access-evidence/")


def inv_key(model, version, name):
    return f"inventory/{model}/{version}/{name}"


def _t(r):
    return dt.datetime.fromisoformat(r["time"])


def _put_rows(rows, key):
    return sorted((r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") == "Success"
                   and str(r.get("path", "")).endswith("/" + key)), key=_t)


def inventory_open(inv, cfg, developer, stores, validator=None):
    """The model inventory opens a development. Its write time, from the access records, starts the window."""
    body = {"model_id": cfg["model_id"], "version": cfg["version"], "developer_identity": developer,
            "development_stores": stores, "validation_identity": validator, "opened_by": inv.login, "opened_at": now().isoformat()}
    v, _ = inv.put_object(cfg["dev_bucket"], inv_key(cfg["model_id"], cfg["version"], "opened.json"), json.dumps(body, indent=1).encode())
    return body


def collect_access(acc, developer, stores, start, end):
    """Every access record that bears on a development: all identities on the development stores, and the
    developer identity anywhere. Returns rows and whether any query may have been cut short."""
    rows, truncated = {}, False
    for q in [dict(buckets=stores, login=None), dict(buckets=None, login=developer)]:
        got = acc.access_records(q["login"], start, end, buckets=q["buckets"])
        truncated |= getattr(acc, "truncated", False)
        for r in got:
            rows[(r.get("s3_request_id"), r["time"], r["rpc_type"], str(r.get("path")))] = r
    return sorted(rows.values(), key=_t), truncated


def inventory_file(inv, acc, cfg, lookback_hours=24, settle_s=120):
    """The inventory files a finished development: finds the record's filing in the access records, takes the
    fingerprint itself, and seals the access records of the window in the locked store."""
    m, ver, b = cfg["model_id"], cfg["version"], cfg["dev_bucket"]
    opened = json.loads(inv.get_object(b, inv_key(m, ver, "opened.json"), inv.latest_version(b, inv_key(m, ver, "opened.json")))[0])
    # Access records reach the queryable table some seconds after the access (about 15 s seen on the storage
    # system tested). Wait until the record's filing and every read it names are present, up to settle_s.
    import time
    rec = json.loads(inv.get_object(b, f"{cfg['records_prefix']}/{m}/{ver}.json",
                                    inv.latest_version(b, f"{cfg['records_prefix']}/{m}/{ver}.json"))[0])
    want = {norm_rid(i) for d in rec["data_used_in_development"] for i in str(d["request_id"]).split(",") if i}
    t0 = time.monotonic()
    while True:
        end = now()
        rows, truncated = collect_access(acc, opened["developer_identity"], opened["development_stores"],
                                         end - dt.timedelta(hours=lookback_hours), end)
        have = {norm_rid(r.get("s3_request_id")) for r in rows}
        if want <= have or time.monotonic() - t0 > settle_s:
            break
        time.sleep(5)
    settled = want <= have
    opens = _put_rows(rows, inv_key(m, ver, "opened.json"))
    rec_key = f"{cfg['records_prefix']}/{m}/{ver}.json"
    filings = _put_rows(rows, rec_key)
    assert opens and filings, "open or filing not found in the access records"
    opened_at, filed = _t(opens[0]), filings[0]
    # The window for the development stores reaches back to the previous inventory event for this model.
    prev = [r for r in rows if r["rpc_type"] == "PUT_OBJECT" and f"/inventory/{m}/" in str(r.get("path"))
            and r["login_name"] == inv.login and _t(r) < opened_at]
    start = max(map(_t, prev)) if prev else opened_at - dt.timedelta(hours=lookback_hours)
    window = [r for r in rows if start <= _t(r) <= _t(filed)]
    raw, _ = inv.get_object(b, rec_key, norm_version(filed.get("s3_version_id")))
    ev = "".join(json.dumps(r, default=str) + "\n" for r in window).encode()
    ev_key = f"access-evidence/{m}/{ver}.jsonl"
    inv.put_object(b, ev_key, ev)
    filed_doc = {"model_id": m, "version": ver, "record_key": rec_key, "record_version": norm_version(filed.get("s3_version_id")),
                 "record_sha256": sha256(raw), "filed_by": filed["login_name"], "filed_at": filed["time"],
                 "opened_at": opened_at.isoformat(), "window_start": start.isoformat(), "access_evidence_key": ev_key,
                 "access_evidence_sha256": sha256(ev), "access_evidence_rows": len(window), "access_query_complete": not truncated, "access_records_settled": settled,
                 "settle_seconds": round(time.monotonic() - t0, 1),
                 "filed_into_inventory_by": inv.login, "at": now().isoformat()}
    inv.put_object(b, inv_key(m, ver, "filed.json"), json.dumps(filed_doc, indent=1).encode())
    return filed_doc


def validate(store, model, version, dev_bucket, inventory_identity, access_store=None, try_alter=True):
    """Independent validation from the inventory alone: given the model and version, nothing from the developer."""
    findings, replicated, complete = [], True, True

    def note(passed, text, part="complete"):
        nonlocal replicated, complete
        if part == "replicated":
            replicated &= passed
        else:
            complete &= passed
        findings.append(("PASS" if passed else "FAIL", text))

    acc = access_store or store
    fk = inv_key(model, version, "filed.json")
    filed = json.loads(store.get_object(dev_bucket, fk, store.latest_version(dev_bucket, fk))[0])
    opened = json.loads(store.get_object(dev_bucket, inv_key(model, version, "opened.json"),
                                         store.latest_version(dev_bucket, inv_key(model, version, "opened.json")))[0])
    raw, _ = store.get_object(dev_bucket, filed["record_key"], filed["record_version"])
    note(sha256(raw) == filed["record_sha256"], "model record matches the fingerprint the inventory took at filing")
    entry = json.loads(raw)
    note(entry["development"]["developer_identity"] == opened["developer_identity"] == filed["filed_by"],
         f"record filed by {filed['filed_by']}, the developer the inventory opened this development for")
    ev, _ = store.get_object(dev_bucket, filed["access_evidence_key"], store.latest_version(dev_bucket, filed["access_evidence_key"]))
    note(sha256(ev) == filed["access_evidence_sha256"], f"sealed access records intact ({filed['access_evidence_rows']} rows)")
    note(filed["access_query_complete"], "access record queries at filing were complete (no query reached its row limit)")
    rows = [json.loads(l) for l in ev.decode().splitlines() if l.strip()]
    # Cross-check the sealed copy against the live access records while they are still kept.
    live, trunc = collect_access(acc, opened["developer_identity"], opened["development_stores"],
                                 dt.datetime.fromisoformat(filed["window_start"]), dt.datetime.fromisoformat(filed["filed_at"]))
    key = lambda r: (norm_rid(r.get("s3_request_id")), r["rpc_type"], str(r.get("path")))
    if live:
        missing = [r for r in live if key(r) not in {key(x) for x in rows}]
        note(not missing and not trunc, f"sealed access records match the live ones ({len(live)} live rows in the window, {len(missing)} missing from the seal)")
    else:
        findings.append(("INFO", "live access records for the window have aged out; the sealed copy is the evidence"))
    findings.append(("INFO", f"window from the inventory: {filed['window_start'][11:19]} (previous inventory event or lookback) "
                             f"to filing {filed['filed_at'][11:19]} UTC; opened {filed['opened_at'][11:19]}"))
    # Data unchanged and estimation replicated.
    tables, held = [], None
    for d in entry["data_used_in_development"]:
        if d["kind"] == "object":
            data, _ = store.get_object(d["bucket"], d["key"], d["version_id"])
            note(sha256(data) == d["sha256"], f"development data {d['key']} version {d['version_id']} unchanged")
            try:
                tables.append(from_csv(data))
            except Exception as e:
                note(False, f"development data {d['key']} could not be read as a table ({type(e).__name__})")
        else:
            held, _ = store.read_table(d["bucket"], d["schema"], d["table"], snapshot=d["snapshot"])
            note(table_digest(held) == d["digest"] and held.num_rows == d["rows"],
                 f"hold-out table {d['schema']}.{d['table']} as of {d['snapshot']} unchanged ({held.num_rows} rows)")
    if held is not None and len(tables) == sum(d["kind"] == "object" for d in entry["data_used_in_development"]):
        coef = estimate(pa.concat_tables(tables))
        worst = max(abs(coef[k] - v) for k, v in entry["parameter_estimates"].items())
        note(worst <= TOL, f"parameter estimation replicated (largest difference {worst:.1e}, tolerance {TOL:.0e})", "replicated")
        note(performance(coef, held) == entry["performance"]["hold_out"], "hold-out performance replicated", "replicated")
    else:
        note(False, "parameter estimation not attempted: development data incomplete", "replicated")
    # Completeness, both ways, over the sealed records.
    validation_id = opened.get("validation_identity")      # named by the inventory, not by the developer
    reads_all = [r for r in rows if r["rpc_type"] in ("GET_OBJECT", "QUERY_DATA") and r.get("status") == "Success"
                 and r["login_name"] != inventory_identity]
    reads = [r for r in reads_all if r["login_name"] != validation_id]
    if validation_id and len(reads) != len(reads_all):
        findings.append(("INFO", f"{len(reads_all) - len(reads)} reads by the validation identity {validation_id} named by the inventory, "
                                 "treated as validation, not development"))
    opened_at = dt.datetime.fromisoformat(filed["opened_at"])
    dev_any = [r for r in reads if r["login_name"] == opened["developer_identity"] and _t(r) >= opened_at]
    store_reads = [r for r in reads if any(f"/{s}/" in str(r.get("path")) or r.get("s3_bucket_name") == s for s in opened["development_stores"])
]
    named_objects = {(d["key"], norm_version(d["version_id"])) for d in entry["data_used_in_development"] if d["kind"] == "object"}
    named = [(norm_rid(i), d) for d in entry["data_used_in_development"] for i in str(d["request_id"]).split(",") if i]

    # Reads named by other developments filed in the inventory (for example one running at the same time).
    others = {}
    for k in store.list_keys(dev_bucket, f"inventory/{model}/"):
        if k.endswith("/filed.json") and k != fk:
            o = json.loads(store.get_object(dev_bucket, k, store.latest_version(dev_bucket, k))[0])
            oe = json.loads(store.get_object(dev_bucket, o["record_key"], o["record_version"])[0])
            for d in oe["data_used_in_development"]:
                for i in str(d["request_id"]).split(","):
                    if i:
                        others[norm_rid(i)] = o["version"]
    by_other = {}

    def accounted(r):
        rid = norm_rid(r.get("s3_request_id"))
        if rid in {i for i, _ in named}:
            return True
        path, ver = str(r.get("path") or ""), norm_version(r.get("s3_version_id"))
        if any(path.endswith("/" + k) and ver == v for k, v in named_objects):
            return True
        if rid in others:
            by_other[rid] = others[rid]
            return True
        return False
    # Reads of the development stores by anyone since the previous inventory event, and reads anywhere by the
    # developer since opening; reads of model records (earlier versions) are not development data.
    scope = {key(r): r for r in store_reads + dev_any if "/model-records/" not in str(r.get("path"))}
    unexplained = [r for r in scope.values() if not accounted(r)]
    who = sorted({r["login_name"] for r in scope.values()})
    note(bool(scope) and not unexplained,
         f"{len(scope)} data reads in scope (development stores, any identity, since the previous inventory event; "
         f"the developer anywhere since opening; identities {', '.join(who)}), {len(unexplained)} not named in the record"
         + "".join(f"\n        not named: {r.get('rpc_type')} {r.get('path')} by {r.get('login_name')} at {r.get('time')}" for r in unexplained))
    if by_other:
        findings.append(("INFO", f"{len(by_other)} of those reads are named by other filed developments: "
                                 + ", ".join(sorted(set(by_other.values())))))
    have = {norm_rid(r.get("s3_request_id")) for r in reads}
    missing = [(i, d) for i, d in named if i not in have]
    note(not missing, f"{len(named)} reads named in the record, {len(missing)} with no access record"
         + "".join(f"\n        no access record: request {i} ({d.get('key') or d.get('table')})" for i, d in missing))
    bad = [r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") == "Success"
           and any(p in str(r.get("path")) for p in ("/inventory/", "/access-evidence/")) and r["login_name"] != inventory_identity]
    refused = [r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") != "Success"
               and any(p in str(r.get("path")) for p in ("/inventory/", "/access-evidence/"))]
    note(not bad, f"no identity but the inventory wrote inventory entries in the window ({len(refused)} attempts refused)")
    if try_alter:
        d = next(d for d in entry["data_used_in_development"] if d["kind"] == "object")
        until = store.retained_until(d["bucket"], d["key"], d["version_id"])
        if until and until > now():
            status = store.delete_version(d["bucket"], d["key"], d["version_id"])
            note(status == "AccessDenied", f"attempt to remove development data refused ({status}); retained until {until:%Y-%m-%d %H:%M} UTC")
        else:
            findings.append(("INFO", "removal not attempted: the retention lock on the development data has ended"))
    return replicated and complete, findings, entry, rows, replicated, complete

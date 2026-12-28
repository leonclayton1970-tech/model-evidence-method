"""Model inventory, access ledger and independent validation (round ten).

Roles, each its own identity and keys:
  inventory   declares genesis, opens developments (one at a time for a model), issues validation sessions,
              files developments, seals the ledger, records dispositions; alone writes inventory/ and access-evidence/
  developer   develops and files the model record and its code; denied inventory/, access-evidence/, validation/
  validator   validates from the inventory alone, only inside a session the inventory issued; alone writes validation/

Ledger. From genesis, every access record on the controlled stores (any identity) and every record of each
developer identity anywhere is sealed in consecutive segments with no gap, each carrying the fingerprint of its
rows and of the previous segment. At every seal the earlier segments are compared again with the live access
records, and any record that arrived late is sealed into the new segment beside its rows. Nothing before genesis
is examined.

Matching is exact and the developer cannot choose it: a read matches a named object only if its store, full
path (store root + key) and version all equal the named ones; a named table only if store and full table path
match. A request ID in the record is only a pointer: the access record it points to must itself be that named
item. The developer may make exactly one hold-out query, and only after every development-data read.

Attribution. Every data read in the ledger, from genesis to the seal taken at the development's filing, by any
identity, must be one of:
(a) a named read of a filed development, by its developer, in its window (times from the access records), where
    that development is the one under validation or has a validation outcome and is found complete when its
    record is checked again now (an earlier outcome is never taken at its word);
(b) the validation identity reading data a development names, inside a validation session the inventory issued
    for that development (from the inventory's session record to the validator's outcome);
(c) a read named in the abandonment record of an abandoned development, by its developer, in its window, and
    inside no other development's window;
(d) the inventory or validator reading control records under the exact control paths.
A read that is none of these fails the development if it falls between its opening and the seal at its filing.
An earlier one fails it too, unless the inventory has recorded a disposition of that read and the validation
function has accepted it; the outcome then cites the disposition. A read of a hold-out table outside a filed
development can never be disposed.

No two developments of a model may be open at once: the inventory refuses to open a second, and a development
whose window overlaps another's fails. A hold-out read inside any abandoned development, by anyone, fails every
development filed after it that uses that hold-out.

The validator does not execute code filed by the developer: it re-estimates with its own reviewed
implementation of the documented method and reports whether the filed code is byte-identical to it. It also
tests that the hold-out sample shares no key with the development sample.

Round ten (ninth review, N32, N33 and N27).
Hold-outs are declared. The inventory declares each hold-out table with its point-in-time copy, row count and
fingerprint; a model record must name a declared hold-out by exactly that copy. The table must have been written
on record, only by the hold-out owner the start declaration names, and only before its declaration, and the live
table must equal the copy. Any data read of a declared hold-out that is not a named read of a development
validated clean, a validation session or the owner's own check before the declaration spends that hold-out for
good: it can never be disposed for a development that uses it, whoever filed it. A hold-out may be used by no
more developments than the start declaration allows. The validation identity cannot accept a disposition of
its own read.
A start declaration is one link of a chain. When an earlier one exists the new one must name it by fingerprint,
give a reason, be accepted by the validation function, and begin exactly where the earlier ledger was sealed.
Validation then reads the earlier ledger as well: what it left unexplained needs a disposition under the new
start, and what happened to a hold-out there still counts.

Findings wording follows PRA SS1/23 and the EU AI Act (skills/regulatory-review).
"""
import datetime as dt, json, math, time
import numpy as np

import pyarrow as pa

import importlib.util, os
from model import from_csv, norm_rid, norm_version, sha256, table_digest
from store import csv_bytes, now

REVIEWED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reviewed", "model_reviewed.py")
SESSION_LIMIT = dt.timedelta(minutes=30)
FAILED_STATUSES = {"AccessDenied", "NoSuchKey", "NoSuchVersion", "NoSuchBucket", "InvalidRange", "Forbidden", "NotFound"}
EPOCH = "r10"       # the name of the start declaration this version of the code makes
RULES = 11          # written into the start declaration; an earlier ledger in the chain is read under its own
                    # (round eleven, after the outside reviews of 28 Dec 2026, kept the start's name: the name is a label)
HOLDOUT_USES_ALLOWED = 2                              # developments that may use one hold-out, stated at the start
STARTS = "inventory/_genesis-"
HEARTBEAT = f"inventory/_heartbeat-{EPOCH}"          # HEARTBEAT_OBJECTS objects in every controlled store, read in turn
HEARTBEAT_OBJECTS = 6                                 # repeat reads of one object inside 5 s can merge into one record
HEARTBEAT_INTERVAL_S = 1
HEARTBEAT_ALLOWED_GAP_S = 3
HEARTBEAT_REQUIRED = True
START_SLACK_S = 5       # the first start's ledger may begin this long after its declared time, the clocks' allowance
GENESIS = f"inventory/_genesis-{EPOCH}.json"
LEDGER = f"access-evidence/ledger-{EPOCH}/"
DATA_READS = {"GET_OBJECT", "QUERY_DATA", "GET_DATA", "FINISH_DATA"}   # audit_op_type read-data in 5.5.3
OBJECT_META = {"HEAD_OBJECT", "GET_OBJECT_RETENTION"}                   # return user metadata of one object
META_OPS = {"LIST_SCHEMAS", "LIST_TABLES", "LIST_COLUMNS", "GET_TABLE_STATS", "LIST_OBJECTS", "LIST_OBJECT_VERSIONS",
            "LIST_OBJECTS_V2", "HEAD_BUCKET"} | OBJECT_META
WRITE_OPS = {"PUT_OBJECT", "DELETE_OBJECT", "INSERT_ROWS", "CREATE_SCHEMA", "CREATE_TABLE"}
CONTROL = ("inventory/", "access-evidence/", "model-records/", "model-candidates/", "validation/")
SETTLE_MARGIN_S = 60
LISTING_EXEMPT_S = 2                                  # the database client's own root listing before a table query
LIVE_RETENTION = dt.timedelta(days=7)                 # how long the storage system keeps live access records (test system)
FOREVER = dt.datetime.max.replace(tzinfo=dt.timezone.utc)




def gkey(e=None):
    return GENESIS if e in (None, EPOCH) else f"{STARTS}{e}.json"


def lprefix(e=None):
    return LEDGER if e in (None, EPOCH) else f"access-evidence/ledger-{e}/"


def set_epoch(name):
    """Tests only: the engine's start declaration name is a constant of the code a start pins."""
    global EPOCH, GENESIS, LEDGER, HEARTBEAT
    EPOCH, GENESIS, LEDGER, HEARTBEAT = name, f"{STARTS}{name}.json", f"access-evidence/ledger-{name}/", f"inventory/_heartbeat-{name}"


VALIDATION_CODE = [os.path.join(os.path.dirname(os.path.abspath(__file__)), f) for f in ("control.py", "store.py", "model.py")]


def validation_code_sha():
    return sha256(b"".join(open(p, "rb").read() for p in VALIDATION_CODE))


def load_reviewed(expected_sha):
    """The validator's reviewed implementation: its own pinned copy, never the developer's working file and
    never the filed code. Loaded only if its fingerprint equals the one declared at genesis."""
    raw = open(REVIEWED, "rb").read()
    if sha256(raw) != expected_sha:
        return None, raw
    spec = importlib.util.spec_from_file_location("model_reviewed", REVIEWED)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m, raw


def is_read(r):
    """A data read is any GET_OBJECT or QUERY_DATA not refused or missing; partial and unknown statuses count."""
    return r["rpc_type"] in DATA_READS and r.get("status") not in FAILED_STATUSES


def T(r):
    return dt.datetime.fromisoformat(r["time"])


def Ts(s):
    return dt.datetime.fromisoformat(s)


def rowkey(r):
    return (norm_rid(r.get("s3_request_id")), r["time"], r["rpc_type"], str(r.get("path")), r.get("login_name"))


def keyed(rows):
    """((key, n), row) for each row, n counting identical keys, so that records with no request ID, which can
    be identical in every field, do not collapse into one (eighth review, Q6)."""
    seen, out = {}, []
    for r in rows:
        k = rowkey(r)
        n = seen.get(k, 0)
        seen[k] = n + 1
        out.append(((k, n), r))
    return out


def get_latest(store, bucket, key):
    return store.get_object(bucket, key, store.latest_version(bucket, key))[0]


def pair_count_auc(reviewed, coef, t, block=2000):
    """The share of defaulter and non-defaulter pairs in which the defaulter scores higher, a tie counting as
    half. Counted pair by pair, in blocks; None when one outcome class is absent."""
    X, y = reviewed.design(t)
    s = X @ np.array([coef["intercept"]] + [coef[c] for c in reviewed.FEATURES])
    pos, neg = s[y == 1], s[y != 1]
    if not len(pos) or not len(neg):
        return None
    wins = 0.0
    for i in range(0, len(pos), block):
        d = pos[i:i + block, None] - neg[None, :]
        wins += float((d > 0).sum()) + 0.5 * float((d == 0).sum())
    return wins / (len(pos) * len(neg))


def jload(store, bucket, key):
    return json.loads(get_latest(store, bucket, key))


def full(g, bucket, key):
    return g["store_roots"][bucket].rstrip("/") + "/" + key


def is_obj(g, r, bucket, key, version=None):
    return (r.get("s3_bucket_name") == bucket and str(r.get("path")) == full(g, bucket, key)
            and (version is None or norm_version(r.get("s3_version_id")) == norm_version(version)))


def is_control(g, r):
    b = r.get("s3_bucket_name")
    return b in g["store_roots"] and any(str(r.get("path")).startswith(full(g, b, p)) for p in CONTROL)


def puts(rows, g, bucket, key, by=None):
    return sorted((r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") == "Success"
                   and is_obj(g, r, bucket, key) and (by is None or r["login_name"] == by)), key=T)


def table_path(g, d):
    return full(g, d["bucket"], f"{d['schema']}/{d['table']}")


def is_table(g, r, d):
    return r.get("s3_bucket_name") == d["bucket"] and str(r.get("path")) == table_path(g, d)


def matches(g, d, r):
    """Does access record r read the named item d? Exact store, path and version; request IDs only as pointers."""
    if d["kind"] == "object":
        return is_obj(g, r, d["bucket"], d["key"], d["version_id"])
    return is_table(g, r, d) and norm_rid(r.get("s3_request_id")) in {norm_rid(i) for i in str(d["request_id"]).split(",") if i}


def named_read(g, rec, r):
    return any(matches(g, d, r) for d in rec["data_used_in_development"])


def touches_named_data(g, rec, r):          # for validation reads: any read of data this record names
    for d in rec["data_used_in_development"]:
        if d["kind"] == "object" and is_obj(g, r, d["bucket"], d["key"], d["version_id"]):
            return True
        if d["kind"] == "table" and is_table(g, r, d):
            return True
    c = rec.get("code_filed")
    return bool(c) and is_obj(g, r, c["bucket"], c["key"], c["version_id"])


# ---------------------------------------------------------------- inventory

def starts_in_store(store, bucket):
    """name -> (key, body, fingerprint of its latest version) for every start declaration in the inventory's store."""
    out = {}
    for k in sorted(store.list_keys(bucket, "inventory/")):
        if k.startswith(STARTS) and k.endswith(".json"):
            raw = get_latest(store, bucket, k)
            try:
                body = json.loads(raw)
            except Exception:
                body = {}
            out[k[len(STARTS):-5]] = (k, body, sha256(raw))
    return out


def genesis(inv, bucket, store_roots, validator, acc=None, reason=None, holdout_owner=None):
    """The start declaration. If an earlier one is in the store (ninth review, N33) this one needs a reason, seals
    the earlier ledger through to now, begins exactly where that seal ends and names the earlier start and the
    head of its ledger by fingerprint. It counts only once the validation function has accepted it."""
    acc = acc or inv
    body = {"reviewed_implementation_sha256": sha256(open(REVIEWED, "rb").read()),
            "audit_settings": inv.audit_settings(), "validation_code_sha256": validation_code_sha(), "store_roots": store_roots, "controlled_stores": sorted(store_roots), "validation_identity": validator,
            "inventory_identity": inv.login, "declared_at": now().isoformat(), "epoch": EPOCH, "rules": RULES,
            "holdout_owner_identity": holdout_owner, "holdout_uses_allowed": HOLDOUT_USES_ALLOWED,
            "heartbeat": {"interval_s": HEARTBEAT_INTERVAL_S, "allowed_gap_s": HEARTBEAT_ALLOWED_GAP_S,
                          "objects_per_store": HEARTBEAT_OBJECTS, "stores": sorted(store_roots),
                          "accepted_outage": f"a stop of every access record on a store shorter than {HEARTBEAT_ALLOWED_GAP_S - HEARTBEAT_INTERVAL_S} s "
                                             f"is never seen and one shorter than {HEARTBEAT_ALLOWED_GAP_S} s may not be; "
                                             "nor is the loss of one identity's records while the inventory's keep arriving"},
            "live_record_retention_days": LIVE_RETENTION.days,
            "scope": "access on the controlled stores from this point on, and what the chain of earlier start declarations "
                     "named here recorded; nothing before the first of them is examined"}
    everything = starts_in_store(inv, bucket)
    # Review of round eleven, WV1: a start whose ledger a later start closed is not declared again.
    closed_by = sorted(e for e, (_, b, _) in everything.items() if (b.get("previous_start") or {}).get("epoch") == EPOCH)
    if EPOCH in everything and closed_by:
        raise SystemExit(f"start {EPOCH} is already declared and its ledger was closed when start {closed_by[0]} was declared; it cannot be declared again")
    earlier = {e: v for e, v in everything.items() if e != EPOCH}
    if earlier:
        if not reason:
            raise SystemExit(f"an earlier start declaration is in the store ({', '.join(sorted(earlier))}); a new one needs a recorded reason")
        # Tenth review, W6: a development open across a new start belongs to neither ledger and spends its hold-out.
        keys = inv.list_keys(bucket, "inventory/")
        pe = max(earlier, key=lambda e: Ts(earlier[e][1]["declared_at"]) if earlier[e][1].get("declared_at") else dt.datetime.min.replace(tzinfo=dt.timezone.utc))
        # An opening made under a start older than the latest is history that start left behind (review of round
        # eleven, WO1); only one made under the latest start is open across this one.
        def under(k):
            try:
                return jload(inv, bucket, k).get("epoch")
            except Exception:
                return None
        still = sorted(k[len("inventory/"):-len("/opened.json")] for k in keys if k.endswith("/opened.json")
                       and k.replace("opened.json", "filed.json") not in keys and k.replace("opened.json", "abandoned.json") not in keys
                       and under(k) == pe)
        if still:
            raise SystemExit(f"a development is open ({', '.join(still)}); file or abandon it before a new start declaration")
        end, settled, _ = settle(inv, acc, bucket, epoch=pe)
        meta = seal(inv, acc, bucket, end, settled, epoch=pe)        # the earlier ledger, closed where this one begins
        body.update({"declared_at": meta["end"], "reason": reason,
                     "previous_start": {"epoch": pe, "key": earlier[pe][0], "sha256": earlier[pe][2],
                                        "ledger_head_sha256": meta["segment_sha256"], "ledger_segments": meta["seq"] + 1,
                                        "ledger_sealed_through": meta["end"]},
                     "start_declarations_in_the_store": sorted(earlier)})
    inv.put_object(bucket, GENESIS, json.dumps(body, indent=1).encode())
    return body


def accept_start(val, bucket):
    """The validation function accepts the start declaration by fingerprint (two functions for a new start)."""
    raw = get_latest(val, bucket, GENESIS)
    body = {"epoch": EPOCH, "start_sha256": sha256(raw), "accepted_by": val.login, "at": now().isoformat()}
    val.put_object(bucket, f"validation/_starts/{EPOCH}.accepted.json", json.dumps(body, indent=1).encode())
    return body


def declare_holdout(inv, bucket, model, d):
    """The inventory declares a hold-out: the table, its point-in-time copy, row count and fingerprint, as the
    hold-out owner states them (ninth review, N27). The inventory does not read the table."""
    k = f"inventory/{model}/holdouts/"
    n = len([x for x in inv.list_keys(bucket, k) if x.endswith(".json")]) + 1
    body = {"model_id": model, "holdout": n, "bucket": d["bucket"], "schema": d["schema"], "table": d["table"],
            "snapshot": d["snapshot"], "digest": d["digest"], "rows": d["rows"], "declared_by": inv.login,
            "at": now().isoformat(), "epoch": EPOCH}
    inv.put_object(bucket, f"{k}{n:03d}.json", json.dumps(body, indent=1).encode())
    return body


def declared_holdouts(store, g, rows, bucket, model):
    """(store, table path) -> declaration, for declarations written once by the inventory in these rows. The
    first declaration of a table stands."""
    out, found = {}, []
    for k in sorted(store.list_keys(bucket, f"inventory/{model}/holdouts/")):
        if not k.endswith(".json"):
            continue
        p = puts(rows, g, bucket, k, g["inventory_identity"])
        if g.get("rules", 9) >= 11:
            # Review of round eleven, DC3v: a declaration written again does not drop out. Its first version stands.
            if not p:
                continue
            try:
                d = json.loads(store.get_object(bucket, k, norm_version(p[0].get("s3_version_id")))[0])
                table_path(g, d)
            except Exception:
                continue
            d["_versions"] = store.version_count(bucket, k)
        else:
            if len(p) != 1 or store.version_count(bucket, k) != 1:
                continue
            d = jload(store, bucket, k)
        d["_declared_at"], d["_key"] = T(p[0]), k
        found.append(d)
    # Which of two declarations of one table stands is decided by the time on record, not by the key (tenth review, DC3).
    for d in sorted(found, key=lambda d: d["_declared_at"]):
        out.setdefault((d["bucket"], table_path(g, d)), d)
    return out


def _ensure(inv, bucket, key, body):
    try:
        return inv.latest_version(bucket, key)
    except Exception:
        return inv.put_object(bucket, key, body)[0]


def heartbeat(inv, bucket, seconds, interval=None, stores=None):
    """The inventory reads one heartbeat object in every controlled store every interval seconds. Each read
    leaves an access record, so a gap in a store's heartbeat rows shows that access records were not being
    written there (auditing switched off and on again for the system or for that store, or records lost) even
    if the settings were restored before the next seal. Several objects in turn, because repeat reads of one
    object by one user on one connection within 5 s are merged into a single record. Before genesis exists
    only the inventory's own store is known; the other stores join as soon as genesis names them."""
    interval = HEARTBEAT_INTERVAL_S if interval is None else interval
    vs, known = {}, [bucket] if stores is None else list(stores)

    def add(b):
        vs[b] = [(f"{HEARTBEAT}-{i}.json", _ensure(inv, b, f"{HEARTBEAT}-{i}.json", b'{"purpose": "access-record heartbeat"}'))
                 for i in range(HEARTBEAT_OBJECTS)]
    for b in known:
        add(b)
    end, n = time.monotonic() + seconds, 0
    while time.monotonic() < end:
        if stores is None and len(known) == 1:
            try:
                known = sorted(set(known) | set(jload(inv, bucket, GENESIS)["controlled_stores"]))
                for b in known:
                    if b not in vs:
                        add(b)
            except Exception:
                pass
        for b in known:
            k, v = vs[b][n % HEARTBEAT_OBJECTS]
            inv.get_object(b, k, v)
        n += 1
        time.sleep(interval)
    return n


def heartbeat_gaps(g, rows, start, end):
    """Per controlled store: the heartbeat reads, and every interval longer than the allowed gap."""
    allowed = dt.timedelta(seconds=g.get("heartbeat", {}).get("allowed_gap_s", HEARTBEAT_ALLOWED_GAP_S))
    n, gaps = 0, []
    for b in g["controlled_stores"]:
        beats = sorted(T(r) for r in rows if r["login_name"] == g["inventory_identity"] and r["rpc_type"] == "GET_OBJECT"
                       and r.get("s3_bucket_name") == b and str(r.get("path")).startswith(full(g, b, "inventory/_heartbeat-")))
        n += len(beats)
        pts = [start] + beats + [end]
        gaps += [(b, x, y) for x, y in zip(pts, pts[1:]) if y - x > allowed]
    return n, gaps


def file_abandonment(dev, bucket, model, version, items, reason):
    """The developer of a development that will not be filed names every read it made, as a model record would."""
    body = {"model_id": model, "version": version, "developer_identity": dev.login, "reason": reason,
            "data_read": items, "at": now().isoformat()}
    key = f"model-records/{model}/{version}.abandoned.json"
    dev.put_object(bucket, key, json.dumps(body, indent=1).encode())
    return key


def inventory_abandon(inv, acc, bucket, model, version):
    """Close a development that will not be filed. The developer's abandonment record is fingerprinted; its
    named reads, inside its window, are then attributed to it. The inventory also counts, from the access
    records, the developer's data reads in the window and how many of them the record does not name; those stay
    unattributed and fail later developments until disposed. A hold-out read in any abandoned development
    fails every later development that uses that hold-out, whoever made it."""
    if inv.list_keys(bucket, f"inventory/{model}/{version}/filed.json"):
        raise SystemExit("already filed; cannot abandon")
    g = jload(inv, bucket, GENESIS)
    opened = jload(inv, bucket, f"inventory/{model}/{version}/opened.json")
    end, settled, waited = settle(inv, acc, bucket)
    key = f"model-records/{model}/{version}.abandoned.json"
    rows = acc.access_records(None, Ts(g["declared_at"]), end, buckets=[bucket])
    f = puts(rows, g, bucket, key, opened["developer_identity"])
    op = puts(rows, g, bucket, f"inventory/{model}/{version}/opened.json", inv.login)
    if len(f) != 1 or not op:
        raise SystemExit(f"expected one abandonment record by {opened['developer_identity']} and an opening, found {len(f)} and {len(op)}")
    raw, _ = inv.get_object(bucket, key, norm_version(f[0].get("s3_version_id")))
    rec = dict(json.loads(raw))
    rec["data_used_in_development"] = rec.get("data_read", [])
    mine = [r for r in acc.access_records(opened["developer_identity"], T(op[0]), T(f[0])) if is_read(r)]
    unnamed = [r for r in mine if not named_read(g, rec, r)]
    body = {"model_id": model, "version": version, "record_key": key, "record_version": norm_version(f[0].get("s3_version_id")),
            "record_sha256": sha256(raw), "closed_at": f[0]["time"], "abandoned_by": inv.login, "at": now().isoformat(),
            "data_reads_by_the_developer_in_the_window": len(mine),
            "reads_the_record_does_not_name": [{"rpc_type": r["rpc_type"], "path": str(r.get("path")), "time": r["time"]} for r in unnamed]}
    inv.put_object(bucket, f"inventory/{model}/{version}/abandoned.json", json.dumps(body, indent=1).encode())
    return body


def abandoned_developments(store, g, rows, bucket, model):
    """version -> (developer, opened, closed, abandonment record), with times from the access records."""
    out = {}
    for k in store.list_keys(bucket, f"inventory/{model}/"):
        if k.endswith("/abandoned.json"):
            v = k.split("/")[-2]
            o = puts(rows, g, bucket, f"inventory/{model}/{v}/opened.json", g["inventory_identity"])
            if not o:
                continue                                  # opened before this genesis: out of scope
            a = jload(store, bucket, k)
            raw = store.get_object(bucket, a["record_key"], a["record_version"])[0]
            if sha256(raw) == a["record_sha256"]:
                rec = json.loads(raw)
                rec["data_used_in_development"] = rec["data_read"]
                out[v] = (jload(store, bucket, f"inventory/{model}/{v}/opened.json")["developer_identity"], T(o[0]),
                          Ts(a["closed_at"]), rec)
    return out


def open_developments(inv, bucket, model):
    """(versions opened under this genesis and neither filed nor abandoned, every version ever opened). An
    opening carries the epoch of the genesis it was made under; one from an earlier genesis is out of scope, as
    everything before genesis is (found on the test system, 28 Dec 2026: openings left from earlier rounds)."""
    keys = inv.list_keys(bucket, f"inventory/{model}/")
    opened = {k.split("/")[-2] for k in keys if k.endswith("/opened.json")}
    closed = {k.split("/")[-2] for k in keys if k.endswith(("/filed.json", "/abandoned.json"))}
    still = [v for v in sorted(opened - closed) if jload(inv, bucket, f"inventory/{model}/{v}/opened.json").get("epoch") == EPOCH]
    return still, sorted(opened)


def inventory_open(inv, bucket, model, version, developer):
    """One development of a model at a time, for any developer (eighth review, N24): a second opening is
    refused until the first is filed or abandoned, so no read can sit in two windows."""
    still, ever = open_developments(inv, bucket, model)
    if version in ever:
        raise SystemExit(f"development {version} of {model} has been opened before")
    if still:
        raise SystemExit(f"development {', '.join(still)} of {model} is still open; file or abandon it before opening {version}")
    body = {"model_id": model, "version": version, "developer_identity": developer, "opened_by": inv.login, "epoch": EPOCH}
    inv.put_object(bucket, f"inventory/{model}/{version}/opened.json", json.dumps(body, indent=1).encode())
    return body


def open_session(inv, bucket, model, version):
    """The inventory issues a validation session; the validator cannot open one itself."""
    k = f"inventory/{model}/{version}/sessions/"
    n = len(inv.list_keys(bucket, k))
    body = {"model_id": model, "version": version, "session": n + 1, "issued_by": inv.login}
    inv.put_object(bucket, f"{k}{n + 1:03d}.json", json.dumps(body).encode())
    return body


def developer_identities(store, bucket):
    return sorted({jload(store, bucket, k)["developer_identity"] for k in store.list_keys(bucket, "inventory/") if k.endswith("/opened.json")})


def ledger_rows(store, acc, bucket, start, end, epoch=None):
    """Every access record in [start, end] on the controlled stores, by bucket name and by store path, and of
    every developer identity anywhere. Returns (rows, truncated, query statistics)."""
    g = jload(store, bucket, gkey(epoch))
    rows, truncated, stats = {}, False, {}
    roots = [v.rstrip("/") + "/" for v in g["store_roots"].values()]
    queries = [dict(buckets=g["controlled_stores"]), dict(paths=roots)]
    queries += [dict(login=d) for d in developer_identities(store, bucket)]
    for q in queries:
        for k, r in keyed(acc.access_records(q.get("login"), start, end, buckets=q.get("buckets"), paths=q.get("paths"))):
            rows.setdefault(k, r)
        truncated |= getattr(acc, "truncated", False)
        for k, v in (getattr(acc, "stats", None) or {}).items():
            stats[k] = max(stats.get(k, 0), v) if k == "largest_answer" else stats.get(k, 0) + v
    return sorted(rows.values(), key=T), truncated, stats


def ledger(store, bucket, epoch=None):
    return [jload(store, bucket, k) for k in sorted(store.list_keys(bucket, lprefix(epoch))) if k.endswith(".meta.json")]


def settle(inv, acc, bucket, margin_s=None, cap_s=240, epoch=None):
    margin_s = SETTLE_MARGIN_S if margin_s is None else margin_s
    mark = now()
    _, rid = inv.get_object(bucket, gkey(epoch), inv.latest_version(bucket, gkey(epoch)))
    t0 = time.monotonic()
    while True:
        seen = [r for r in acc.access_records(inv.login, mark - dt.timedelta(seconds=5), now() + dt.timedelta(seconds=5))
                if norm_rid(r.get("s3_request_id")) == norm_rid(rid)]
        if seen and time.monotonic() - t0 >= margin_s:
            return T(seen[0]), True, round(time.monotonic() - t0, 1)      # the storage system's time, not the host's
        if time.monotonic() - t0 > cap_s:
            return mark, False, round(time.monotonic() - t0, 1)
        time.sleep(5 if margin_s else 0.01)


def seal(inv, acc, bucket, end, settled, epoch=None):
    g, LEDGER = jload(inv, bucket, gkey(epoch)), lprefix(epoch)
    # Tenth review, W4: a later start closed this ledger where it began; nothing more is sealed into it.
    closed_by = sorted(e for e, (_, body, _) in starts_in_store(inv, bucket).items()
                       if (body.get("previous_start") or {}).get("epoch") == (epoch or EPOCH))
    if closed_by:
        raise SystemExit(f"the ledger of start {epoch or EPOCH} was closed when start {closed_by[0]} was declared; nothing more is sealed into it")
    led = ledger(inv, bucket, epoch)
    if led:
        start, prev_sha, seq = Ts(led[-1]["end"]), led[-1]["segment_sha256"], led[-1]["seq"] + 1
    elif g.get("previous_start"):
        start, prev_sha, seq = Ts(g["declared_at"]), "genesis", 0      # exactly where the earlier ledger was sealed
    else:
        gp = puts(acc.access_records(inv.login, now() - dt.timedelta(days=7), now() + dt.timedelta(seconds=5)), g, bucket, gkey(epoch), inv.login)
        start, prev_sha, seq = T(gp[0]), "genesis", 0
    rows, truncated, stats = ledger_rows(inv, acc, bucket, start, end, epoch)
    rows = [r for r in rows if start < T(r) <= end]
    body = "".join(json.dumps(r, default=str, sort_keys=True) + "\n" for r in rows).encode()
    inv.put_object(bucket, f"{LEDGER}{seq:06d}.jsonl", body)
    # Records that reached the live access records after the segment covering their time was sealed (eighth
    # review, N8): compare every earlier segment still inside live retention with the live records again, and
    # seal what is new beside this segment, so a late record becomes part of the ledger for good.
    late, late_sha, back_to = [], None, None
    if led:
        back_to = max(Ts(led[0]["start"]), now() - LIVE_RETENTION)
        have = {k for k, _ in keyed(sealed_rows(inv, bucket, upto=seq, epoch=epoch)[1])}
        live, t2, s2 = ledger_rows(inv, acc, bucket, back_to, start, epoch)
        truncated |= t2
        late = [r for k, r in keyed(live) if k not in have and back_to < T(r) <= start]
        if late:
            lbody = "".join(json.dumps(r, default=str, sort_keys=True) + "\n" for r in late).encode()
            inv.put_object(bucket, f"{LEDGER}{seq:06d}.late.jsonl", lbody)
            late_sha = sha256(lbody)
    meta = {"seq": seq, "start": start.isoformat(), "end": end.isoformat(), "rows": len(rows), "rows_sha256": sha256(body),
            "previous_segment_sha256": prev_sha, "query_complete": not truncated, "records_settled": settled,
            "late_rows": len(late), "late_rows_sha256": late_sha, "compared_again_back_to": back_to.isoformat() if back_to else None,
            "query_statistics": stats or None,
            "audit_settings_sha256": sha256(json.dumps(inv.audit_settings(), sort_keys=True, default=str).encode())}
    meta["segment_sha256"] = sha256(json.dumps(meta, sort_keys=True).encode())
    inv.put_object(bucket, f"{LEDGER}{seq:06d}.meta.json", json.dumps(meta, indent=1).encode())
    return meta


def inventory_file(inv, acc, bucket, model, version, records_prefix="model-records"):
    g = jload(inv, bucket, GENESIS)
    opened = jload(inv, bucket, f"inventory/{model}/{version}/opened.json")
    rec_key = f"{records_prefix}/{model}/{version}.json"
    end, settled, waited = settle(inv, acc, bucket)
    rows = acc.access_records(None, Ts(g["declared_at"]), end, buckets=[bucket])   # nothing before genesis
    op = puts(rows, g, bucket, f"inventory/{model}/{version}/opened.json", inv.login)
    f = puts(rows, g, bucket, rec_key, opened["developer_identity"])
    if len(op) != 1 or len(f) != 1:
        raise SystemExit(f"expected one opening and one filing, found {len(op)} and {len(f)}")
    raw, _ = inv.get_object(bucket, rec_key, norm_version(f[0].get("s3_version_id")))
    meta = seal(inv, acc, bucket, end, settled)
    doc = {"model_id": model, "version": version, "record_key": rec_key, "record_version": norm_version(f[0].get("s3_version_id")),
           "record_sha256": sha256(raw), "filed_by": f[0]["login_name"], "filed_at": f[0]["time"],
           "opened_at": op[0]["time"], "times_from": "access records", "sealed_through_segment": meta["seq"],
           "settle_seconds": waited, "filed_into_inventory_by": inv.login, "at": now().isoformat()}
    inv.put_object(bucket, f"inventory/{model}/{version}/filed.json", json.dumps(doc, indent=1).encode())
    return doc, meta


def checkpoint(inv, acc, bucket):
    end, settled, _ = settle(inv, acc, bucket)
    return seal(inv, acc, bucket, end, settled)


def inventory_dispose(inv, bucket, model, reads, reason):
    """The inventory's dated disposition of data reads that nothing explains (eighth review, N5 with N23): what
    they were and why later developments may proceed. It counts only once the validation function accepts it."""
    k = f"inventory/{model}/dispositions/"
    n = len([x for x in inv.list_keys(bucket, k) if x.endswith(".json")]) + 1
    body = {"model_id": model, "disposition": n, "reason": reason, "disposed_by": inv.login, "at": now().isoformat(),
            "reads": [{"s3_request_id": norm_rid(r.get("s3_request_id")), "time": r["time"], "rpc_type": r["rpc_type"],
                       "path": str(r.get("path")), "login_name": r.get("login_name")} for r in reads]}
    inv.put_object(bucket, f"{k}{n:03d}.json", json.dumps(body, indent=1).encode())
    return body


def accept_disposition(val, bucket, model, n):
    """The validation function accepts a disposition by fingerprint, so a later edit of it is not accepted."""
    raw = get_latest(val, bucket, f"inventory/{model}/dispositions/{n:03d}.json")
    body = {"model_id": model, "disposition": n, "disposition_sha256": sha256(raw), "accepted_by": val.login, "at": now().isoformat()}
    val.put_object(bucket, f"validation/{model}/dispositions/{n:03d}.accepted.json", json.dumps(body, indent=1).encode())
    return body


def inventory_close(inv, bucket, kind, about, reason):
    """Tenth review, N35: a recorded way, by two functions, to close a state that would otherwise fail every later
    development for good. The inventory writes exactly what the state is and why work may go on; it counts once
    the validation function has accepted it by fingerprint and both writes are sealed. The ledger and its
    findings stay as they are, and every outcome that relies on a closure lists it. Kinds: "start-declared-again"
    (about: epoch, versions, standing_sha256) and "heartbeat-gap" (about: epoch, store, from, to)."""
    k = "inventory/_closures/"
    n = len([x for x in inv.list_keys(bucket, k) if x.endswith(".json")]) + 1
    body = {"closure": n, "kind": kind, "about": about, "reason": reason, "closed_by": inv.login, "at": now().isoformat(), "epoch": EPOCH}
    inv.put_object(bucket, f"{k}{n:03d}.json", json.dumps(body, indent=1, sort_keys=True).encode())
    return body


def accept_closure(val, bucket, n):
    raw = get_latest(val, bucket, f"inventory/_closures/{n:03d}.json")
    body = {"closure": n, "closure_sha256": sha256(raw), "accepted_by": val.login, "at": now().isoformat()}
    val.put_object(bucket, f"validation/_closures/{n:03d}.accepted.json", json.dumps(body, indent=1).encode())
    return body


def accepted_closures(store, g, rows, bucket):
    """Closures written once by the inventory and accepted, by fingerprint, by the validation identity, both on record."""
    out = []
    for k in sorted(store.list_keys(bucket, "inventory/_closures/")):
        if not k.endswith(".json"):
            continue
        ak = f"validation/_closures/{k.split('/')[-1][:-5]}.accepted.json"
        if len(puts(rows, g, bucket, k, g["inventory_identity"])) != 1 or not puts(rows, g, bucket, ak, g["validation_identity"]):
            continue
        try:
            raw = get_latest(store, bucket, k)
            if jload(store, bucket, ak).get("closure_sha256") == sha256(raw):
                out.append(json.loads(raw))
        except Exception:
            continue
    return out


def known_gaps(store, bucket, epoch=None):
    """The heartbeat gaps in one sealed ledger, as the validation will report them: (store, from, to)."""
    g = jload(store, bucket, gkey(epoch))
    led, rows = sealed_rows(store, bucket, epoch=epoch)
    return heartbeat_gaps(g, rows, Ts(led[0]["start"]), Ts(led[-1]["end"]))[1] if led else []


def live_comparison(store, acc, bucket, led, rows, epoch=None):
    """One ledger's sealed rows against the live access records, both ways, for as far back as live records are
    kept, and field by field for the records found on both sides (outside review, 28 Dec 2026)."""
    t0, t1 = Ts(led[0]["start"]), Ts(led[-1]["end"])
    live, trunc, _ = ledger_rows(store, acc, bucket, t0, t1, epoch)
    live = [r for r in live if t0 < T(r) <= t1]
    sealed, lv = dict(keyed(rows)), dict(keyed(live))
    horizon = max(t0, now() - LIVE_RETENTION + dt.timedelta(hours=1))      # an hour's margin at the edge of retention
    miss = [r for k, r in lv.items() if k not in sealed]
    gone = [r for k, r in sealed.items() if k not in lv and T(r) > horizon]
    fields = ("status", "s3_version_id", "protocol", "transaction_id", "s3_bucket_name")
    differ = [k for k in sealed if k in lv and any(str(sealed[k].get(f)) != str(lv[k].get(f)) for f in fields)]
    return live, miss, gone, differ, trunc, horizon, t0


# ---------------------------------------------------------------- validation

def sealed_rows(store, bucket, upto=None, epoch=None):
    """The ledger's segments and every row in them, late rows included (marked with the segment that sealed them)."""
    led, rows, LEDGER = ledger(store, bucket, epoch), [], lprefix(epoch)
    if upto is not None:
        led = [m for m in led if m["seq"] < upto]
    for m in led:
        rows += [json.loads(l) for l in get_latest(store, bucket, f"{LEDGER}{m['seq']:06d}.jsonl").decode().splitlines() if l.strip()]
        if m.get("late_rows"):
            rows += [dict(json.loads(l), arrived_late_sealed_in_segment=m["seq"])
                     for l in get_latest(store, bucket, f"{LEDGER}{m['seq']:06d}.late.jsonl").decode().splitlines() if l.strip()]
    return led, rows


def filed_developments(store, bucket, model, epoch=None, until=None):
    devs, g = {}, jload(store, bucket, gkey(epoch))
    for k in store.list_keys(bucket, f"inventory/{model}/"):
        if k.endswith("/filed.json"):
            f = jload(store, bucket, k)
            if "opened_at" not in f or Ts(f["opened_at"]) < Ts(g["declared_at"]) or (until and Ts(f["opened_at"]) >= until):
                continue                                  # opened under another start declaration
            o = jload(store, bucket, k.replace("filed.json", "opened.json"))
            raw = store.get_object(bucket, f["record_key"], f["record_version"])[0]
            if g.get("rules", 9) >= 11:
                # Review of round eleven, WM1: a record that cannot be read names nothing. Its own validation fails;
                # the validations after it go on, with its reads left to be explained.
                try:
                    rec = json.loads(raw)
                    items = rec.setdefault("data_used_in_development", [])
                    good = isinstance(items, list) and all(
                        isinstance(d, dict) and isinstance(d.get("bucket"), str) and (
                            (d.get("kind") == "object" and isinstance(d.get("key"), str) and "version_id" in d) or
                            (d.get("kind") == "table" and isinstance(d.get("schema"), str) and isinstance(d.get("table"), str)))
                        for d in items)
                except Exception:
                    good = False
                if not good:
                    rec = {"data_used_in_development": [], "_malformed": True}
            else:
                rec = json.loads(raw)
                rec.setdefault("data_used_in_development", [])
            rec["_sha256"] = sha256(raw)
            devs[f["version"]] = (o, f, rec)
    return devs


def validation_sessions(g, rows, bucket, model, devs=None):
    """Sessions issued by the inventory after the development's filing: from the session record to the validator's
    next outcome for that version, or SESSION_LIMIT, whichever is first. Returns (version, start, end, outcome_row)."""
    out = []
    issued = sorted((r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") == "Success"
                     and r["login_name"] == g["inventory_identity"]
                     and str(r.get("path")).startswith(full(g, bucket, f"inventory/{model}/")) and "/sessions/" in str(r.get("path"))), key=T)
    outcomes = sorted((r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") == "Success"
                       and r["login_name"] == g["validation_identity"]
                       and str(r.get("path")).startswith(full(g, bucket, f"validation/{model}/"))), key=T)
    busy_until = None
    for s in issued:
        v = str(s["path"]).split(f"inventory/{model}/")[1].split("/sessions/")[0]
        if busy_until is not None and T(s) < busy_until:
            continue                                  # one session at a time: an overlapping one is no session
        if devs is not None and (v not in devs or T(s) <= Ts(devs[v][1]["filed_at"])):
            continue                                  # a session issued before filing is no session
        e = next((o for o in outcomes if T(o) > T(s) and str(o["path"]) == full(g, bucket, f"validation/{model}/{v}.json")), None)
        end = min(T(e), T(s) + SESSION_LIMIT) if e else T(s) + SESSION_LIMIT
        out.append((v, T(s), end, e if e and T(e) <= T(s) + SESSION_LIMIT else None))
        busy_until = end
    return out


def development_windows(store, g, rows, bucket, model, devs):
    """version -> (developer, opened, closed, kind) for every development the inventory opened since genesis:
    filed, abandoned or still open (closed is then the end of time)."""
    out, keys = {}, store.list_keys(bucket, f"inventory/{model}/")
    for k in keys:
        if not k.endswith("/opened.json"):
            continue
        v = k.split("/")[-2]
        o = puts(rows, g, bucket, k, g["inventory_identity"])
        if not o:
            continue                                      # before this genesis, or not sealed yet
        dev = jload(store, bucket, k)["developer_identity"]
        if v in devs:
            out[v] = (dev, T(o[0]), Ts(devs[v][1]["filed_at"]), "filed")
        elif f"inventory/{model}/{v}/abandoned.json" in keys:
            out[v] = (dev, T(o[0]), Ts(jload(store, bucket, f"inventory/{model}/{v}/abandoned.json")["closed_at"]), "abandoned")
        else:
            out[v] = (dev, T(o[0]), FOREVER, "open")
    return out


def accepted_dispositions(store, g, rows, bucket, model):
    """read key -> disposition number, for dispositions written once by the inventory and accepted, by
    fingerprint, once by the validation identity."""
    out = {}
    for k in store.list_keys(bucket, f"inventory/{model}/dispositions/"):
        if not k.endswith(".json"):
            continue
        n = k.split("/")[-1][:-5]
        ak = f"validation/{model}/dispositions/{n}.accepted.json"
        if len(puts(rows, g, bucket, k, g["inventory_identity"])) != 1 or len(puts(rows, g, bucket, ak, g["validation_identity"])) != 1:
            continue                                      # not sealed yet, rewritten, or not accepted
        raw = get_latest(store, bucket, k)
        if jload(store, bucket, ak).get("disposition_sha256") != sha256(raw):
            continue
        for r in json.loads(raw)["reads"]:
            out[(norm_rid(r.get("s3_request_id")), r["time"], r["rpc_type"], str(r["path"]), r.get("login_name"))] = int(n)
    return out


class Ledger:
    """Everything a validation reads from the inventory and the sealed ledger, loaded once."""

    def __init__(self, store, bucket, model, led=None, rows=None, epoch=None, until=None, segments=None):
        self.store, self.bucket, self.model = store, bucket, model
        self.epoch = epoch or EPOCH
        self.g = jload(store, bucket, gkey(epoch))
        self.rules = self.g.get("rules", 9)
        if rows is None:
            led, rows = sealed_rows(store, bucket, upto=segments, epoch=epoch)
        self.led, self.rows = led, sorted(rows, key=T)
        # The chain of start declarations (ninth review, N33): the earlier ledger is read as well.
        self.prior, self.prior_error, ps = None, None, self.g.get("previous_start")
        if ps:
            try:
                # Round eleven: the earlier ledger is read as far as this start closed it. A segment sealed into
                # it afterwards (tenth review, W4) covers a period this start's own ledger holds, and is left out.
                self.prior = Ledger(store, bucket, model, epoch=ps["epoch"], until=Ts(self.g["declared_at"]),
                                    segments=ps.get("ledger_segments") if self.rules >= 11 else None)
            except Exception as e:
                self.prior_error = f"{type(e).__name__}: {e}"
        self.chain = [self] + (self.prior.chain if self.prior else [])
        self.devs = filed_developments(store, bucket, model, epoch, until)
        self.sessions = validation_sessions(self.g, self.rows, bucket, model, self.devs)
        self.abandoned = abandoned_developments(store, self.g, self.rows, bucket, model)
        self.windows = development_windows(store, self.g, self.rows, bucket, model, self.devs)
        self.disposed = accepted_dispositions(store, self.g, self.rows, bucket, model)
        self._core, self._busy, self._outcome = {}, set(), {}
        g = self.g
        self.control_ids = (g["inventory_identity"], g["validation_identity"])
        # every hold-out table any record names, filed or abandoned
        recs = [rec for _, _, rec in self.devs.values()] + [rec for _, _, _, rec in self.abandoned.values()]
        self.holdouts = {(d["bucket"], table_path(g, d)) for rec in recs for d in rec["data_used_in_development"] if d["kind"] == "table"}
        # Declared hold-outs, this start's and those of the starts before it; the earlier ledgers see them too,
        # so that the owner's check of a table made before a later start declared it is read the same way.
        self.declared = dict(self.prior.declared) if self.prior else {}
        for k, d in declared_holdouts(store, g, self.rows, bucket, model).items():
            self.declared.setdefault(k, d)
        self.owner = g.get("holdout_owner_identity")
        for x in self.chain[1:]:
            x.declared, x.owner = self.declared, self.owner
        self._history, self._out = {}, None
        self.set_groups()

    def set_groups(self, pairs=()):
        """Hold-outs that are one set of rows under several names (tenth review, N36): declarations with the same
        fingerprint, and every pair the validation found to share rows. Uses, stray reads and the rule on
        dispositions apply to the group, not to the name."""
        parent = {k: k for k in self.declared}

        def find(k):
            while parent[k] != k:
                k = parent[k]
            return k

        if self.rules >= 11:
            by = {}
            for k, d in self.declared.items():
                by.setdefault(d.get("digest"), []).append(k)
            for a, b in [(ks[0], k) for ks in by.values() for k in ks[1:]] + [p for p in pairs if p[0] in parent and p[1] in parent]:
                parent[find(a)] = find(b)
        comp = {}
        for k in parent:
            comp.setdefault(find(k), set()).add(k)
        self.group = {k: frozenset(comp[find(k)]) for k in parent}
        self._history, self._core, self._out = {}, {}, None
        for x in self.chain[1:]:
            x.group = self.group

    # -- outcomes ---------------------------------------------------------------------------------------
    def outcome_ok(self, v):
        """A development has a usable validation outcome only if the outcome's latest version closed a session
        the inventory issued after its filing, says the estimation was replicated and the record complete,
        carries the validation code fingerprint declared at genesis, cites a ledger segment that existed when
        it was written, and its filed validation output has the fingerprint the outcome states. Its statement
        that the record is complete is still checked again (core)."""
        if v in self._outcome:
            return self._outcome[v]
        ok, g, store, bucket = False, self.g, self.store, self.bucket
        for u, s0, s1, e in self.sessions:
            if u != v or e is None:
                continue
            k = f"validation/{self.model}/{v}.json"
            latest = puts(self.rows, g, bucket, k, g["validation_identity"])
            if not latest or norm_version(latest[-1].get("s3_version_id")) != norm_version(e.get("s3_version_id")):
                continue
            try:
                o = json.loads(store.get_object(bucket, k, norm_version(e.get("s3_version_id")))[0])
                heads = {m["segment_sha256"] for m in self.led if Ts(m["end"]) <= T(e)}
                vo = o.get("validation_output") or {}
                out_ok = bool(vo) and sha256(store.get_object(bucket, vo["key"], vo["version_id"])[0]) == vo["sha256"]
                ok = bool(o.get("record_complete") and o.get("parameter_estimation_replicated")
                          and o.get("validation_code_sha256") == g.get("validation_code_sha256")
                          and o.get("ledger_head_sha256") in heads and out_ok)
            except Exception:
                ok = False
        self._outcome[v] = ok
        return ok

    def validated(self, provisional=()):
        """Developments whose named reads count: the one under validation, and every other with a usable
        outcome whose record is found complete when checked again now."""
        out = set(provisional)
        for u in self.devs:
            if u in out:
                continue
            if u in self._busy:
                if self.outcome_ok(u):
                    out.add(u)
            elif self.outcome_ok(u) and self.core(u):
                out.add(u)
        return out

    # -- attribution ------------------------------------------------------------------------------------
    def in_other_window(self, t, v):
        return [u for u, (_, b0, b1, _) in self.windows.items() if u != v and b0 <= t <= b1]

    def attribute(self, r, validated):
        g, t, who = self.g, T(r), r["login_name"]
        for v, (d, a0, a1, arec) in self.abandoned.items():
            if who == d and a0 <= t <= a1 and named_read(g, arec, r) and not self.in_other_window(t, v):
                return f"abandoned development {v}"
        if who in self.control_ids and is_control(g, r):
            return "control records"
        d = self.declared.get((r.get("s3_bucket_name"), str(r.get("path"))))
        if d is not None and who == self.owner and who not in self.control_ids and t <= d["_declared_at"]:
            return "hold-out provisioning"                # the owner checking what it wrote, before handing it over
        if who == g["validation_identity"]:
            for v, s0, s1, closed in self.sessions:
                if closed is not None and s0 <= t <= s1 and v in self.devs and (
                        touches_named_data(g, self.devs[v][2], r)
                        # round eleven: the validation compares every declared hold-out with the one under test
                        or (self.rules >= 11 and (r.get("s3_bucket_name"), str(r.get("path"))) in self.declared)):
                    return f"validation session for {v}"
            return None
        for v, (o, f, rec) in self.devs.items():
            if who == o["developer_identity"] and Ts(f["opened_at"]) <= t <= Ts(f["filed_at"]) and named_read(g, rec, r):
                return f"development {v}" if v in validated else f"NOT VALIDATED {v}"
        return None

    def named_by_filed(self, r):
        g, t, who = self.g, T(r), r["login_name"]
        return next((v for v, (o, f, rec) in self.devs.items() if who == o["developer_identity"]
                     and Ts(f["opened_at"]) <= t <= Ts(f["filed_at"]) and named_read(g, rec, r)), None)

    def disposition(self, r, hold=None):
        """The accepted disposition covering this read, if it may be disposed at all. A read by the validation
        identity cannot be: that identity would be accepting the disposition of its own read (ninth review, DS4).
        A read of a declared hold-out can be set aside only for a development that uses another hold-out, given
        as hold; for one that uses it, and for the ledger audit, never (N32). Under an earlier start's rules, a
        read of a hold-out table that no filed development names could not be."""
        n = self.disposed.get(rowkey(r))
        if n is None:
            return None
        key = (r.get("s3_bucket_name"), str(r.get("path")))
        if self.rules >= 10:
            if r.get("login_name") == self.g["validation_identity"]:
                return None
            if key in self.declared and (hold is None or key in hold) and not (self.rules >= 11 and self.failed_use(r)):
                return None
        elif key in self.holdouts and self.named_by_filed(r) is None:
            return None
        return n

    def failed_use(self, r):
        """Round eleven (tenth review, N35): r is the named hold-out query of a filed development that did not
        validate clean. The two functions may dispose it, and it then counts as one use of the hold-out."""
        for X in self.chain:
            v = X.named_by_filed(r)
            if v is not None:
                return (X.epoch, v) if X.may_count_as_failed_use(v) else None
        return None

    def may_count_as_failed_use(self, v):
        """Review of round eleven, FU1 and RT1b: only a development made under these rules, whose record names one
        hold-out, and which the validation function has validated and filed an outcome for."""
        if self.rules < 11 or v not in self.devs:
            return False
        kinds = [d["kind"] for d in self.devs[v][2]["data_used_in_development"]]
        return kinds.count("table") == 1 and any(u == v and e is not None for u, s0, s1, e in self.sessions)

    def outstanding(self):
        """What this ledger leaves unexplained, for the start declaration after it: its own unattributed data
        reads with no accepted disposition, and those carried into it and not disposed here either. Each is
        (row, label, start it was made under)."""
        if self._out is None:
            carried = [(r, a, e) for r, a, e in (self.prior.outstanding() if self.prior else []) if self.disposition(r) is None]
            self._out = carried + [(r, a, self.epoch) for r, a in self.unattributed() if self.disposition(r) is None]
        return self._out

    def holdout_history(self, key, provisional=()):
        """Everything on record about one declared hold-out, across the chain of start declarations, oldest
        first: the developments validated clean that named it, the data reads of it that are neither such a
        named read, a validation session nor the owner's check before the declaration, and its writes."""
        memo = (key, tuple(sorted(provisional)))
        if memo in self._history:
            return self._history[memo]
        users, stray, writes = [], [], []
        grp = getattr(self, "group", {}).get(key, frozenset([key]))
        for L in reversed(self.chain):
            val = L.validated(provisional if L is self else ())
            for u in sorted(val, key=lambda u: L.devs[u][1]["filed_at"]):
                if any(d["kind"] == "table" and (d["bucket"], table_path(L.g, d)) in grp for d in L.devs[u][2]["data_used_in_development"]):
                    users.append((L.epoch, u, Ts(L.devs[u][1]["filed_at"])))
            for r in L.rows:
                if (r.get("s3_bucket_name"), str(r.get("path"))) not in grp:
                    continue
                if is_read(r):
                    a = L.attribute(r, val)
                    if not (a and a.startswith(("development ", "validation session", "hold-out provisioning"))):
                        stray.append((r, a, L.epoch))
                elif r["rpc_type"] not in META_OPS and r["rpc_type"] not in DATA_READS and r.get("status") not in FAILED_STATUSES:
                    writes.append(r)
        if self.rules >= 11:
            # A failed development's hold-out query, named in its record, made in one transaction and disposed in
            # full by the two functions, is one use of the hold-out and no longer spends it.
            by = {}
            for r, a, e in stray:
                if a and a.startswith("NOT VALIDATED "):
                    by.setdefault((e, a.split(" ", 2)[2]), []).append(r)
            for (e, u), rs in by.items():
                X = next(x for x in self.chain if x.epoch == e)
                if (X.may_count_as_failed_use(u) and all(any(rowkey(r) in y.disposed for y in self.chain) for r in rs)
                        and len({str(r.get("transaction_id")) for r in rs}) == 1):
                    users.append((e, f"{u}, failed, its hold-out query disposed", Ts(X.devs[u][1]["filed_at"])))
                    out = {id(r) for r in rs}
                    stray = [x for x in stray if id(x[0]) not in out]
            users.sort(key=lambda x: x[2])
        self._history[memo] = (users, stray, writes)
        return self._history[memo]

    def unattributed(self, provisional=()):
        """Every data read in the ledger that nothing explains: (row, label or None)."""
        validated = self.validated(provisional)
        bad = []
        for r in self.rows:
            if is_read(r):
                a = self.attribute(r, validated)
                if a is None or a.startswith("NOT VALIDATED"):
                    bad.append((r, a))
        return bad

    # -- completeness of one development's record -------------------------------------------------------
    def span(self, v):
        o, f, rec = self.devs[v]
        w = (Ts(f["opened_at"]), Ts(f["filed_at"]))
        seg_open = next(m for m in self.led if Ts(m["start"]) < w[0] <= Ts(m["end"]))
        seg_file = next(m for m in self.led if m["seq"] == f["sealed_through_segment"])
        return w, Ts(seg_open["start"]), Ts(seg_file["end"])

    def core(self, v, note=None):
        """Is the record of development v complete? Quiet and memoised when called for another development's
        sake; with note() when v is the development under validation."""
        if note is None and v in self._core:
            return self._core[v]
        self._busy.add(v)
        try:
            ok = self._check(v, note or (lambda ok, text, p="complete": None))
        except StopIteration:                             # its opening or filing lies in no sealed segment
            ok = False
        finally:
            self._busy.discard(v)
        if note is None:
            self._core[v] = ok
        return ok

    def _check(self, v, note):
        g, rows, bucket = self.g, self.rows, self.bucket
        o, f, entry = self.devs[v]
        dev_id = o["developer_identity"]
        state = {"ok": True}

        def n(ok, text, p="complete"):
            state["ok"] &= bool(ok)
            note(ok, text, p)

        n(entry["_sha256"] == f["record_sha256"], "model record matches the fingerprint the inventory took at filing")
        n(entry.get("development", {}).get("developer_identity") == dev_id == f["filed_by"],
          f"record filed by {f['filed_by']}, the developer the inventory opened this development for")
        # Outside review, 28 Dec 2026: what the record says of itself was never compared with what it was filed as.
        n(entry.get("model_id") == self.model and str(entry.get("version")) == str(v),
          f"record names the model and version it was filed for ({entry.get('model_id')} {entry.get('version')})")
        # The form of a model record, so that a filing made only to name a read does not count as a development.
        kinds = [d.get("kind") for d in entry["data_used_in_development"]]
        code = entry.get("code_filed") or {}
        n(kinds.count("object") >= 1 and kinds.count("table") == 1 and bool(entry.get("parameter_estimates"))
          and bool(entry.get("performance", {}).get("hold_out"))
          and code.get("sha256") == entry.get("development", {}).get("code_sha256") == g["reviewed_implementation_sha256"],
          "record has the form of a model record: development data, one hold-out, parameter estimates, hold-out performance "
          "and filed code with the fingerprint of the reviewed implementation")
        w, s0, s1 = self.span(v)
        span = [r for r in rows if s0 < T(r) <= s1]
        unknown = sorted({r["rpc_type"] for r in span} - DATA_READS - META_OPS - WRITE_OPS)
        n(not unknown, "every operation in the span is a classified type" + (f"; unclassified: {', '.join(unknown)}" if unknown else ""))

        # One development at a time.
        over = sorted(u for u, (_, b0, b1, _) in self.windows.items() if u != v and b0 <= w[1] and w[0] <= b1)
        n(not over, "no other development of the model was open during this one"
          + (f"; overlapping: {', '.join(f'{u} ({self.windows[u][3]})' for u in over)}" if over else ""))

        # The hold-out and abandoned developments: any read of it in any abandoned window before this filing.
        hold = [d for d in entry["data_used_in_development"] if d["kind"] == "table"]
        seen = [(u, r) for u, (d, a0, a1, _) in self.abandoned.items() for r in rows if a0 <= T(r) <= a1 and T(r) < w[1]
                and is_read(r) and r["login_name"] not in self.control_ids and any(is_table(g, r, h) for h in hold)]
        n(not seen, f"hold-out not read in any abandoned development, by any developer ({len(self.abandoned)} abandoned so far)"
          + "".join(f"\n        hold-out read in abandoned development {u} at {r['time']}" for u, r in seen[:5]))
        hold_keys = {(h["bucket"], table_path(g, h)) for h in hold}
        if self.rules >= 11:
            hold_keys = set().union(*[self.group.get(k, frozenset([k])) for k in hold_keys]) if hold_keys else hold_keys
            # Outside review, 28 Dec 2026: the ledger showed the order of reads, not when the model was finished.
            cand = entry.get("candidate_filed") or {}
            # Review of round eleven, WC1 and CN1: the candidate is read only where the engine files it, among the
            # control records, and it must have been written once.
            place = cand.get("bucket") == self.bucket and cand.get("key") == f"model-candidates/{self.model}/{v}.json"
            try:
                if not place:
                    raise KeyError("candidate not among the control records")
                raw = self.store.get_object(cand["bucket"], cand["key"], cand["version_id"])[0]
                same = (sha256(raw) == cand["sha256"] and json.loads(raw).get("parameter_estimates") == entry.get("parameter_estimates")
                        and self.store.version_count(cand["bucket"], cand["key"]) == 1)
                cp = [r for r in puts(rows, g, cand["bucket"], cand["key"], dev_id)
                      if norm_version(r.get("s3_version_id")) == norm_version(cand["version_id"])]
            except Exception:
                same, cp = False, []
            hq = [T(r) for r in rows if r["login_name"] == dev_id and w[0] <= T(r) <= w[1] and is_read(r) and any(is_table(g, r, h) for h in hold)]
            n(same and len(cp) == 1 and w[0] <= T(cp[0]) <= w[1] and (not hq or T(cp[0]) < min(hq)),
              "the parameter estimates were filed as a candidate among the control records, written once, inside the window and before the hold-out was queried"
              + ("" if cand else " (the record names no candidate)") + ("" if place or not cand else " (the candidate is filed somewhere else and was not read)"))
        if self.rules >= 10:
            # The hold-out is one the inventory declared, by its declared copy (ninth review, N27).
            h = hold[0] if len(hold) == 1 else {}
            key = (h.get("bucket"), table_path(g, h)) if h else None
            decl = self.declared.get(key)
            same = bool(decl) and bool(h.get("snapshot")) and all(h.get(f) == decl.get(f) for f in ("schema", "table", "snapshot", "digest", "rows"))
            n(same, "record names a hold-out the inventory declared, by its declared point-in-time copy, row count and fingerprint"
              + ("" if same else f" (named {h.get('schema')}.{h.get('table')} as of {h.get('snapshot')}; "
                 + (f"declared as of {decl.get('snapshot')}" if decl else "no such hold-out is declared") + ")"))
            if decl:
                users, stray, writes = self.holdout_history(key, {v})
                owner = self.owner
                writes = [r for r in writes if (r.get("s3_bucket_name"), str(r.get("path"))) == key]      # this table's own
                if self.rules >= 11:
                    also = sorted(f"{self.declared[k].get('schema')}.{self.declared[k].get('table')}" for k in self.group.get(key, ()) if k != key)
                    if also:
                        note(None, f"the same rows, or some of them, are also declared as {', '.join(also)}; uses and stray reads are counted for all of them together", "info")
                    # Tenth review, N37 and N27: when the hold-out was declared, who its owner is, and its creation.
                    n(decl["_declared_at"] < w[0], f"hold-out declared before this development was opened (declared {decl['_declared_at']:%H:%M:%S}, opened {w[0]:%H:%M:%S})")
                    dev_ids = sorted({d for X in self.chain for (d, _, _, _) in X.windows.values()})
                    n(bool(owner) and owner not in dev_ids and owner not in self.control_ids,
                      f"the hold-out owner ({owner}) is not an identity any development was opened for, nor the inventory or the validation identity")
                    n(bool(writes) and writes[0]["rpc_type"] == "CREATE_TABLE" and writes[0]["login_name"] == owner,
                      "the hold-out table's creation is on record as its first write, by the owner"
                      + (f" (first write on record: {writes[0]['rpc_type']} by {writes[0]['login_name']})" if writes else ""))
                wrong = [r for r in writes if r["login_name"] != owner or T(r) >= decl["_declared_at"]]
                n(bool(writes) and bool(owner) and not wrong, f"hold-out table written on record only by the hold-out owner ({owner}) and only before its declaration "
                  f"({len(writes)} writes on record" + (f", the first at {writes[0]['time'][:19]}" if writes else ": its creation is not on record in the chain of ledgers")
                  + f"; {len(wrong)} by another identity or after the declaration)"
                  + "".join(f"\n        {r['rpc_type']} by {r['login_name']} at {r['time']}" for r in wrong[:5]))
                # A hold-out read outside a development validated clean spends the hold-out (N32).
                spent = [(r, a, e) for r, a, e in stray if T(r) < w[1]]
                n(not spent, f"hold-out not read outside a development validated clean, a validation session or the owner's check before its "
                  f"declaration ({len(spent)} such data calls since it was written; they cannot be disposed)"
                  + "".join(f"\n        hold-out read by {r['login_name']} at {r['time']} under start {e}" + (f" ({a})" if a else "") for r, a, e in spent[:5])
                  + (f"\n        and {len(spent) - 5} more" if len(spent) > 5 else ""))
                allowed = self.g.get("holdout_uses_allowed", HOLDOUT_USES_ALLOWED)
                before = [f"{u} ({e})" if e != self.epoch else u for e, u, t in users if not (e == self.epoch and u == v) and t < w[1]]
                n(len(before) < allowed, f"hold-out used by {len(before)} earlier development(s) validated clean"
                  + (f" ({', '.join(before)})" if before else "") + f"; the start declaration allows {allowed} in all")
                state["holdout"] = {"table": f"{h.get('schema')}.{h.get('table')}", "snapshot": h.get("snapshot"), "earlier_users": before,
                                    "uses_allowed": allowed, "writes_on_record": len(writes), "first_write": writes[0]["time"] if writes else None,
                                    "reads_that_spent_it": len(spent)}

        def client_root_listing(r):
            """The database client lists the root of the store that holds a table just before it queries that
            table (seen on the test system, 10 Dec 2026): a listing of exactly that store's root, followed within
            LISTING_EXEMPT_S by a table query on the same store by the same identity."""
            b = r.get("s3_bucket_name")
            if b not in g["store_roots"] or str(r.get("path")).rstrip("/") != g["store_roots"][b].rstrip("/"):
                return False
            return any(q["rpc_type"] == "QUERY_DATA" and q["login_name"] == r["login_name"] and q.get("s3_bucket_name") == b
                       and dt.timedelta(0) <= T(q) - T(r) <= dt.timedelta(seconds=LISTING_EXEMPT_S) for q in span)

        lists = [r for r in span if r["rpc_type"].startswith("LIST_OBJECT") and r["login_name"] not in self.control_ids
                 and not client_root_listing(r)]
        n(not lists, f"no object listings by the developer or other identities in the span ({len(lists)}; key names are user content)"
          + ("; " + ", ".join(sorted({str(r.get('path')) for r in lists}))[:300] if lists else ""))
        named_objs = {full(g, d["bucket"], d["key"]) for _, _, rec in self.devs.values() for d in rec["data_used_in_development"] if d["kind"] == "object"}
        named_objs |= {full(g, d["bucket"], d["key"]) for _, _, _, rec in self.abandoned.values() for d in rec["data_used_in_development"] if d["kind"] == "object"}
        heads = [r for r in span if r["rpc_type"] in OBJECT_META and r["login_name"] not in self.control_ids
                 and r.get("status") not in FAILED_STATUSES and str(r.get("path")) not in named_objs]
        n(not heads, f"no object metadata read on an object no record names ({len(heads)}; object metadata is user content)"
          + ("; " + ", ".join(sorted({str(r.get('path')) for r in heads}))[:300] if heads else ""))

        # Every data read from the start of the segment to the seal at filing.
        validated = self.validated({v})
        why, bad, disposed = {}, [], {}
        reads = [r for r in span if is_read(r)]
        for r in reads:
            a = self.attribute(r, validated)
            if a is None or a.startswith("NOT VALIDATED"):
                d = self.disposition(r, hold_keys) if T(r) < w[0] else None      # a read after the opening is never disposed
                if d is None:
                    bad.append((r, a))
                else:
                    disposed[d] = disposed.get(d, 0) + 1
            else:
                k = "this development" if a == f"development {v}" else (a.split(" for ")[0] if a.startswith("validation") else a)
                why[k] = why.get(k, 0) + 1
        n(not bad, f"{len(reads)} data reads from {s0:%H:%M:%S} (start of the segment the development was opened in) to the seal "
          f"at filing ({s1:%H:%M:%S}), every identity; {len(bad)} unattributed"
          + "".join(f"\n        unattributed: {r['rpc_type']} {r.get('path')} by {r['login_name']} at {r['time']}"
                    + (f" ({a})" if a else "") for r, a in bad))
        note(None, "attributed: " + ", ".join(f"{k} {c}" for k, c in sorted(why.items())), "info")

        # Every earlier data read since genesis: explained, or disposed by the inventory and accepted by validation.
        early, early_bad = [r for r in rows if T(r) <= s0 and is_read(r)], []
        for r in early:
            a = self.attribute(r, validated)
            if a is None or a.startswith("NOT VALIDATED"):
                d = self.disposition(r, hold_keys)
                if d is None:
                    early_bad.append((r, a))
                else:
                    disposed[d] = disposed.get(d, 0) + 1
        n(not early_bad, f"{len(early)} earlier data reads, from genesis to the start of that segment; {len(early_bad)} unattributed and not disposed"
          + "".join(f"\n        unattributed earlier: {r['rpc_type']} {r.get('path')} by {r['login_name']} at {r['time']}"
                    + (f" ({a})" if a else "") for r, a in early_bad[:10])
          + (f"\n        and {len(early_bad) - 10} more" if len(early_bad) > 10 else ""))
        # What the earlier start declarations left unexplained needs a disposition under this one (N33).
        if self.prior:
            carried, carried_bad = self.prior.outstanding(), []
            for r, a, e in carried:
                d = self.disposition(r, hold_keys)
                if d is None:
                    carried_bad.append((r, a, e))
                else:
                    disposed[d] = disposed.get(d, 0) + 1
            n(not carried_bad, f"{len(carried)} data reads left unexplained under earlier start declarations; {len(carried_bad)} not disposed under this one"
              + "".join(f"\n        carried from {e}: {r['rpc_type']} {r.get('path')} by {r['login_name']} at {r['time']}"
                        + (f" ({a})" if a else "") for r, a, e in carried_bad[:10])
              + (f"\n        and {len(carried_bad) - 10} more" if len(carried_bad) > 10 else ""))
            state["carried"] = (len(carried), len(carried_bad))
        state["disposed"] = disposed
        if disposed:
            note(None, "relies on accepted dispositions: " + ", ".join(f"{d:03d} ({c} reads)" for d, c in sorted(disposed.items())), "info")

        # Exact named reads, both ways; hold-out discipline.
        mine = [r for r in reads if r["login_name"] == dev_id and w[0] <= T(r) <= w[1]]
        for d in entry["data_used_in_development"]:
            hits = [r for r in mine if matches(g, d, r)]
            if d["kind"] == "object":
                n(bool(hits), f"named read of {d['key']} version {d['version_id']} is on record ({len(hits)})")
            else:
                dev_reads = [T(r) for r in mine if any(matches(g, x, r) for x in entry["data_used_in_development"] if x["kind"] == "object")]
                all_table = [r for r in mine if is_table(g, r, d)]
                # one query may be several data calls (one row per split), but all share one transaction
                txs = {str(r.get("transaction_id")) for r in all_table}
                ok = bool(hits) and len(hits) == len(all_table) and len(txs) == 1 and (not dev_reads or min(T(r) for r in all_table) > max(dev_reads))
                n(ok, f"hold-out queried once, after every development-data read ({len(all_table)} data calls in {len(txs)} transaction(s) by the developer in the window)")
        self._last = state
        return state["ok"]


def chain_breaks(store, bucket, led, epoch=None, times=False):
    prev, prev_end, broken, LEDGER = "genesis", None, [], lprefix(epoch)
    for m in led:
        body = get_latest(store, bucket, f"{LEDGER}{m['seq']:06d}.jsonl")
        if times:                                         # tenth review, N33: a row belongs to its segment's interval
            try:
                inside = all(Ts(m["start"]) < T(json.loads(l)) <= Ts(m["end"]) for l in body.decode().splitlines() if l.strip())
            except Exception:
                inside = False
            if not inside:
                broken.append(m["seq"])
                prev, prev_end = m["segment_sha256"], m["end"]
                continue
        mm = {k: v for k, v in m.items() if k != "segment_sha256"}
        ok = (sha256(body) == m["rows_sha256"] and m["previous_segment_sha256"] == prev
              and sha256(json.dumps(mm, sort_keys=True).encode()) == m["segment_sha256"]
              and (prev_end is None or m["start"] == prev_end) and m["query_complete"] and m["records_settled"]
              and store.version_count(bucket, f"{LEDGER}{m['seq']:06d}.jsonl") == 1
              and store.version_count(bucket, f"{LEDGER}{m['seq']:06d}.meta.json") == 1)
        if ok and m.get("late_rows"):
            lbody = get_latest(store, bucket, f"{LEDGER}{m['seq']:06d}.late.jsonl")
            ok = (sha256(lbody) == m["late_rows_sha256"]
                  and store.version_count(bucket, f"{LEDGER}{m['seq']:06d}.late.jsonl") == 1)
            if ok and times:
                # Review of round eleven, LT1b: a late row belongs to the ledger's own period before this segment.
                try:
                    ok = all(Ts(led[0]["start"]) < T(json.loads(l)) <= Ts(m["start"]) for l in lbody.decode().splitlines() if l.strip())
                except Exception:
                    ok = False
        if not ok:
            broken.append(m["seq"])
        prev, prev_end = m["segment_sha256"], m["end"]
    return broken, prev, prev_end


def validate(store, acc, bucket, model, version, try_alter=True, export_dir=None):
    """Round eleven (tenth review, N35): a validation does not stop. Whatever goes wrong while it runs, a malformed
    record included, becomes a failed line and a failing outcome that can be filed, so the session closes and
    the reads the validation made are accounted for."""
    out, part = [], {"replicated": True, "complete": True, "ledger": True}
    try:
        return _validate(store, acc, bucket, model, version, try_alter, export_dir, out, part)
    except Exception as e:
        for p in ("replicated", "complete", "ledger"):
            part[p] = False
        out.append(("FAIL", f"the validation could not be carried through ({type(e).__name__}: {str(e)[:200]}); every part is failed and this outcome stands in place of none"))
        part["_output"] = "".join(f"{m}  {t}\n" for m, t in out)
        part.setdefault("ledger_head_sha256", None)
        return out, part, {}


def _validate(store, acc, bucket, model, version, try_alter, export_dir, out, part):

    def note(ok, text, p="complete"):
        if p == "info" or ok is None:
            out.append(("INFO", text))
            return
        part[p] &= bool(ok)
        out.append(("PASS" if ok else "FAIL", text))

    info = lambda text: out.append(("INFO", text))
    g = jload(store, bucket, GENESIS)
    L = Ledger(store, bucket, model)
    led, rows = L.led, L.rows
    starts = starts_in_store(store, bucket)
    # Closures of known states, written by the inventory and accepted by the validation function (N35).
    closures, relied = (accepted_closures(store, g, [r for X in L.chain for r in X.rows], bucket) if L.rules >= 11 else []), set()

    def closed(kind, **about):
        for c in closures:
            if c.get("kind") == kind and c.get("about") == about:
                relied.add(c["closure"])
                return c["closure"]
        return None

    def one_version_of_start(e):
        c = store.version_count(bucket, starts[e][0])
        n, why = None, ", one expected"
        for cl in (closures if c != 1 else []):
            ab = cl.get("about") or {}
            if cl.get("kind") != "start-declared-again" or ab.get("epoch") != e or ab.get("versions") != c or ab.get("standing_sha256") != starts[e][2]:
                continue
            # Review of round eleven, SC1: the closure names every version, and they may differ only in their time.
            ids = [str(x) for x in ab.get("version_ids") or []]
            try:
                bodies = [json.loads(store.get_object(bucket, starts[e][0], x)[0]) for x in ids]
                alike = len(set(ids)) == c and all({k: v for k, v in b.items() if k != "declared_at"} ==
                                                   {k: v for k, v in starts[e][1].items() if k != "declared_at"} for b in bodies)
            except Exception:
                alike = False
            if alike:
                n = cl["closure"]
                relied.add(n)
                break
            why = f"; closure {cl['closure']:03d} names it, but the versions differ in more than their time, or are not all named"
        note(c == 1 or n is not None, f"start declaration {e} has one version" if c == 1 else
             f"start declaration {e} has {c} versions" + (f"; they differ only in their time and the one that stands is named in closure {n:03d}, accepted by the validation function" if n else why), "ledger")

    def begins_where_declared(X):
        """Review of round eleven, HO1 and TR1: a ledger begins where its start declaration says, so that no time
        lies between the two. A start that follows another begins at the instant the earlier ledger was sealed
        to; the first start's ledger begins at the write of the declaration itself."""
        s0, d = Ts(X.led[0]["start"]), Ts(X.g["declared_at"])
        if X.g.get("previous_start"):
            return s0 == d
        if s0 > d + dt.timedelta(seconds=START_SLACK_S):
            return False
        try:
            recs = acc.access_records(X.g["inventory_identity"], s0 - dt.timedelta(seconds=1), d + dt.timedelta(seconds=START_SLACK_S))
            gp = puts(recs, X.g, bucket, gkey(X.epoch), X.g["inventory_identity"])
        except Exception:
            gp = []
        return not gp or any(T(r) == s0 for r in gp)

    one_version_of_start(EPOCH)
    if L.rules >= 11:
        for X in L.chain:
            if X.rules >= 10 and X.led:
                note(begins_where_declared(X), f"the ledger of start {X.epoch} begins where its start declaration says "
                     f"({X.led[0]['start'][:19]}); no time lies between the declaration and the first segment", "ledger")
    for k in [f"inventory/{model}/{version}/opened.json", f"inventory/{model}/{version}/filed.json"]:
        c = store.version_count(bucket, k)
        note(c == 1, f"{k}: {c} version(s), one expected", "ledger")
    opened, filed, entry = L.devs[version]

    # The chain of start declarations (ninth review, N33). Every link made under these rules must name the
    # start before it, begin where that start's ledger was sealed, carry a reason and be accepted by validation.
    when = lambda e: Ts(starts[e][1]["declared_at"]) if starts[e][1].get("declared_at") else dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    note(g.get("rules") == RULES, f"start declaration made under the rules this validation applies (round {RULES})", "ledger")
    for X in L.chain:
        if X.rules < 10 or X.epoch not in starts:
            continue
        others = sorted((e for e in starts if e != X.epoch and when(e) <= when(X.epoch)), key=when)
        if X is L:
            later = [e for e in starts if e != X.epoch and when(e) > when(X.epoch)]
            note(not later, f"no start declaration in the store is later than the one this validation runs under ({EPOCH})"
                 + (f"; later: {', '.join(later)}" if later else ""), "ledger")
        if X is not L:
            one_version_of_start(X.epoch)
        if not others:
            continue
        ps, latest = X.g.get("previous_start") or {}, others[-1]
        note(ps.get("epoch") == latest and ps.get("sha256") == starts[latest][2] and bool(X.g.get("reason")),
             f"start declaration {X.epoch} names the start before it ({latest}) by fingerprint and gives a reason"
             + ("" if ps else "; it names none, so everything before it would be forgotten"), "ledger")
        if X.prior is None:
            note(False, f"the ledger of the start before {X.epoch} could not be read" + (f" ({X.prior_error})" if X.prior_error else ""), "ledger")
            continue
        pb, phead, pend = chain_breaks(store, bucket, X.prior.led, epoch=X.prior.epoch, times=L.rules >= 11)
        after = len(ledger(store, bucket, X.prior.epoch)) - len(X.prior.led)
        note(bool(X.prior.led) and not pb and phead == ps.get("ledger_head_sha256") and pend == X.g["declared_at"],
             f"the ledger before it ({X.prior.epoch}, {len(X.prior.led)} segments, {len(X.prior.rows)} access records) is chained without gaps, "
             f"has the head this start names and was sealed through to the moment this start begins ({str(pend)[:19]})"
             + (f"; broken segments {pb}" if pb else "")
             + (f"; {after} segment(s) sealed into it after it was closed are left out, the period they cover being in the ledger of {X.epoch}" if after > 0 else ""), "ledger")
        ak = f"validation/_starts/{X.epoch}.accepted.json"
        ap = puts(X.rows, X.g, bucket, ak, X.g["validation_identity"])
        try:
            # round eleven: an acceptance written again is still an acceptance, if its last version names this start
            acc_ok = (len(ap) >= 1 if L.rules >= 11 else len(ap) == 1) and jload(store, bucket, ak).get("start_sha256") == starts[X.epoch][2]
        except Exception:
            acc_ok = False
        note(acc_ok, f"start declaration {X.epoch} accepted by the validation function, by fingerprint"
             + (f" ({len(ap)} times on record)" if len(ap) > 1 else ""), "ledger")
        if L.rules >= 11:
            # Tenth review, N33: the earlier ledger against the live access records for as long as they are kept,
            # and the hold-out's owner and limit on uses the same from start to start.
            if X.prior.led:
                live, miss, gone, differ, trunc, horizon, t0 = live_comparison(store, acc, bucket, X.prior.led, X.prior.rows, X.prior.epoch)
                if live or gone:
                    note(not miss and not gone and not differ and not trunc,
                         f"the ledger before it ({X.prior.epoch}) matches the live access records both ways ({len(live)} live; {len(miss)} live records "
                         f"missing from it, {len(gone)} of its records missing from the live records, {len(differ)} that differ in a field)", "ledger")
            if X.prior.rules >= 10 and X.prior.g.get("holdout_owner_identity"):       # whatever rules X says it was made under (RL1b)
                same = all(X.g.get(f) == X.prior.g.get(f) for f in ("holdout_owner_identity", "holdout_uses_allowed"))
                note(same, f"start declaration {X.epoch} keeps the hold-out owner and the limit on uses of the start before it"
                     + ("" if same else f" (owner {X.prior.g.get('holdout_owner_identity')} then {X.g.get('holdout_owner_identity')}; "
                        f"limit {X.prior.g.get('holdout_uses_allowed')} then {X.g.get('holdout_uses_allowed')})"), "ledger")
    chained = [X.epoch for X in L.chain[1:]]
    outside = sorted(e for e in starts if e not in chained and e != EPOCH)
    part["start_declarations"] = {"this": EPOCH, "reason": g.get("reason"), "chained_before_it": chained, "older_outside_the_chain": outside}
    if L.rules >= 11:
        # Tenth review, CH1: a start made under rules ten or later cannot be left outside the chain, and a start
        # outside it cannot have been written twice (once to exist, once to say it is old).
        loose = sorted(e for e in outside if starts[e][1].get("rules", 9) >= 10 or store.version_count(bucket, starts[e][0]) != 1)
        note(not loose, f"every start declaration made under rules ten or later is in the chain, and each older one outside it has one version"
             + (f"; not so: {', '.join(loose)}" if loose else ""), "ledger")
    info(f"start declarations in the store: this one ({EPOCH}), {len(chained)} before it in the chain"
         + (f" ({', '.join(chained)})" if chained else "") + f", {len(outside)} older and outside the chain"
         + (f" ({', '.join(outside)}); nothing they cover is examined, and no hold-out older than the chain is accepted" if outside else ""))

    # Ledger chain.
    broken, head, prev_end = chain_breaks(store, bucket, led, times=L.rules >= 11)
    want = sha256(json.dumps(g["audit_settings"], sort_keys=True, default=str).encode())
    changed = [m["seq"] for m in led if m.get("audit_settings_sha256") != want]
    note(not changed, "audit configuration unchanged at every seal since genesis"
         + (f"; changed at segments {changed}" if changed else ""), "ledger")
    late = sum(m.get("late_rows") or 0 for m in led)
    note(bool(led) and not broken, f"access ledger: {len(led)} segments chained without gaps from genesis "
         f"({g['declared_at'][:19]}) to {(prev_end or '-')[:19]}, {len(rows)} access records"
         + (f", {late} of them sealed late" if late else "") + (f"; broken segments {broken}" if broken else ""), "ledger")
    beats, gaps = heartbeat_gaps(g, rows, Ts(led[0]["start"]), Ts(prev_end))
    gap_closed = lambda e, b, x, y: closed("heartbeat-gap", epoch=e, store=b, **{"from": x.isoformat(), "to": y.isoformat()})
    if HEARTBEAT_REQUIRED:
        hb = g.get("heartbeat", {})
        known = [(b, x, y, gap_closed(EPOCH, b, x, y)) for b, x, y in gaps]
        gaps = [(b, x, y) for b, x, y, c in known if c is None]
        note(not gaps, f"access records written without interruption on every controlled store: {beats} heartbeats, no gap over "
             f"{hb.get('allowed_gap_s', HEARTBEAT_ALLOWED_GAP_S)} s from genesis to the end of the ledger"
             + (f", but for {len(known) - len(gaps)} known gap(s) closed on record" if len(known) > len(gaps) else "")
             + "".join(f"\n        gap on {b} {x:%H:%M:%S} to {y:%H:%M:%S}" for b, x, y in gaps[:5])
             + "".join(f"\n        known gap on {b} {x:%H:%M:%S} to {y:%H:%M:%S}, closure {c:03d}: what was read in it is not on record" for b, x, y, c in known if c), "ledger")
    # The ledger against the live access records, both ways, for as far back as live records are kept.
    live, miss, gone, differ, trunc, horizon, t0 = live_comparison(store, acc, bucket, led, rows)
    if L.rules < 11:
        differ = []
    # Outside review, 28 Dec 2026: an empty answer for a period the live records should still hold is a failure.
    if not live and not (L.rules >= 11 and gone):
        part["live_comparison"] = "not possible: no live access records remain for the ledger's period"
        info("ledger NOT compared with the live access records: none remain for its period, so this validation rests on the sealed ledger alone")
        note(not trunc, "access-record query came back whole", "ledger")
    else:
        part["live_comparison"] = "whole period" if horizon == t0 else f"from {horizon.isoformat()} only; earlier live records have expired"
        note(not miss and not gone and not differ and not trunc, f"ledger matches the live access records both ways ({len(live)} live; "
             f"{len(miss)} live records missing from the seal, {len(gone)} sealed records missing from the live records"
             + (f", {len(differ)} that differ in status, version, protocol, transaction or store" if L.rules >= 11 else "") + f"; {part['live_comparison']})", "ledger")

    # Data unchanged; estimation replicated with the validator's own reviewed implementation.
    c = entry.get("code_filed")
    code_raw = store.get_object(c["bucket"], c["key"], c["version_id"])[0] if c else b""
    note(validation_code_sha() == g["validation_code_sha256"], "validation code is the version pinned at genesis", "ledger")
    reviewed, own = load_reviewed(g["reviewed_implementation_sha256"])
    note(reviewed is not None, "validator's reviewed implementation matches the fingerprint declared at genesis", "replicated")
    note(bool(c) and sha256(code_raw) == c["sha256"] == entry["development"]["code_sha256"],
         "code filed with the record matches the fingerprint in the record", "replicated")
    note(code_raw == own, "filed code is byte-identical to the reviewed implementation" if code_raw == own else
         f"filed code differs from the reviewed implementation ({sha256(code_raw or b'')[:12]} vs {sha256(own)[:12]}): "
         "a change of method needs review before validation", "replicated")
    tables, held, exported = [], None, {}
    for d in entry["data_used_in_development"]:
        if d["kind"] == "object":
            data, _ = store.get_object(d["bucket"], d["key"], d["version_id"])
            note(sha256(data) == d["sha256"], f"development data {d['key']} version {d['version_id']} unchanged", "replicated")
            tables.append(from_csv(data))
            exported[f"data/{d['key'].replace('/', '_')}.v{d['version_id']}"] = data
        else:
            held, _ = store.read_table(d["bucket"], d["schema"], d["table"], snapshot=d["snapshot"])
            note(table_digest(held) == d["digest"] and held.num_rows == d["rows"],
                 f"hold-out table {d['schema']}.{d['table']} as of {d['snapshot']} unchanged ({held.num_rows} rows)", "replicated")
            exported[f"data/holdout-{d['schema']}.{d['table']}-{d['snapshot']}.csv"] = csv_bytes(held)
            if L.rules >= 10 and d.get("snapshot"):
                # The live table must still equal the copy, so it does not matter which of the two a query read.
                live_t, _ = store.read_table(d["bucket"], d["schema"], d["table"], snapshot=None)
                note(table_digest(live_t) == d["digest"] and live_t.num_rows == d["rows"],
                     f"live hold-out table equals its point-in-time copy ({live_t.num_rows} rows)", "replicated")
    kinds = [d["kind"] for d in entry["data_used_in_development"]]
    note(kinds.count("table") == 1 and kinds.count("object") >= 1,
         f"record names development data and one hold-out ({kinds.count('object')} objects, {kinds.count('table')} hold-out tables)", "replicated")
    if reviewed is None or held is None or not tables:
        note(False, "parameter estimation not replicated: reviewed implementation, development data or hold-out missing", "replicated")
    else:
        sample = pa.concat_tables(tables)
        coef = reviewed.estimate(sample)
        filed_est = entry.get("parameter_estimates", {})
        note(set(coef) == set(filed_est), "record states every parameter the method estimates", "replicated")
        # Outside review, 28 Dec 2026: a filed value that is not a finite number was passed over by the comparison.
        number = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
        if L.rules >= 11:
            fit = dict(getattr(reviewed, "LAST_FIT", {}))
            note(number(fit.get("last_step")) and fit["last_step"] <= 1e-8,
                 f"the fit converged: the last of {fit.get('iterations')} steps moved no parameter by more than 1e-8 on the standardised scale "
                 f"(largest {fit.get('last_step'):.1e})" if number(fit.get("last_step")) else "the fit did not report how it ended", "replicated")
        odd = sorted(k for k, v in filed_est.items() if not number(v)) + sorted(f"{k} (re-estimated)" for k, v in coef.items() if not number(v))
        note(not odd, "every filed and every re-estimated parameter is a finite number" + (f" (not so: {', '.join(odd)})" if odd else ""), "replicated")
        worst = float("inf") if odd else max([abs(coef[k] - v) for k, v in filed_est.items() if k in coef] or [float("inf")])
        note(worst <= 1e-9, f"parameter estimation replicated by the validator's own implementation (largest difference {worst:.1e})", "replicated")
        perf = entry.get("performance") or {}
        note(reviewed.performance(coef, held) == perf.get("hold_out"), "hold-out performance replicated", "replicated")
        note(reviewed.performance(coef, sample) == perf.get("development"), "development performance replicated", "replicated")
        # The filed code and the reviewed implementation are one text, so a fault in it shows on both sides. The
        # hold-out figure is therefore counted a second way, pair by pair, by code that is not in that text.
        second = pair_count_auc(reviewed, coef, held)
        filed_auc = (perf.get("hold_out") or {}).get("auc")
        same = (second is None and filed_auc is None) or (number(filed_auc) and second is not None and abs(second - filed_auc) <= 1e-6)
        note(same, "hold-out performance agrees with a second calculation, pair by pair with a tie as half "
                   f"({'undefined, one outcome class' if second is None else f'{second:.6f}'}; filed {filed_auc})", "replicated")
        # Independence of the hold-out (eighth review, N29): no key of the hold-out may sit in the development sample.
        key = getattr(reviewed, "KEY", None)
        if key and key in sample.column_names and key in held.column_names:
            shared = set(sample[key].to_pylist()) & set(held[key].to_pylist())
            note(not shared, f"hold-out sample shares no {key} with the development sample ({len(shared)} shared of {held.num_rows})", "replicated")
            cols = [c for c in sample.column_names if c != key and c in held.column_names]
            as_rows = lambda t: set(zip(*[t[c].to_pylist() for c in cols]))
            same = len(as_rows(sample) & as_rows(held))
            note(not same, f"no hold-out row is identical in every other column to a development row ({same} identical)", "replicated")
        else:
            note(False, "independence of the hold-out not tested: the reviewed implementation names no key column present in both samples", "replicated")
    hold = [d for d in entry["data_used_in_development"] if d["kind"] == "table"]
    if L.rules >= 11 and L.declared:
        # Tenth review, N36: a hold-out is its rows, not its name. The validation reads every declared hold-out's
        # copy and joins those that share a row, the key column aside (the same applicants seen at another time
        # are other rows); uses and stray reads count for the group.
        key_col = getattr(reviewed, "KEY", None) if reviewed is not None else None
        seen, unread, pairs = {}, [], []
        for k, d in sorted(L.declared.items()):
            try:
                t, _ = store.read_table(d["bucket"], d["schema"], d["table"], snapshot=d.get("snapshot"))
                # by the columns the model uses, in the model's order, so that a column added or moved changes nothing (HSc)
                want = list(getattr(reviewed, "FEATURES", [])) + [getattr(reviewed, "TARGET", None)] if reviewed is not None else []
                cols = [c for c in want if c in t.column_names] if want and all(c in t.column_names for c in want) else sorted(c for c in t.column_names if c != key_col)
                seen[k] = (set(zip(*[t[c].to_pylist() for c in cols])), table_digest(t) == d.get("digest") and t.num_rows == d.get("rows"))
            except Exception as e:
                unread.append(f"{d.get('schema')}.{d.get('table')} ({type(e).__name__})")
        ks = sorted(seen)
        pairs = [(a, b) for i, a in enumerate(ks) for b in ks[i + 1:] if seen[a][0] & seen[b][0]]
        L.set_groups(pairs)
        changed = sorted(f"{L.declared[k].get('schema')}.{L.declared[k].get('table')}" for k in ks if not seen[k][1])
        note(not unread, f"every declared hold-out of the model could be read and compared with the others ({len(ks)} read, {len(pairs)} pair(s) share rows)"
             + (f"; not read: {', '.join(unread)}" if unread else ""))
        if changed:
            info(f"declared hold-outs whose copy no longer has its declared fingerprint: {', '.join(changed)}")
    earlier = sorted(u for u, (o2, f2, rec2) in L.devs.items() if u != version and Ts(f2["filed_at"]) < Ts(filed["filed_at"])
                     and any(d["kind"] == "table" and any(table_path(g, d) == table_path(g, h) and d["bucket"] == h["bucket"] for h in hold)
                             for d in rec2["data_used_in_development"]))
    part["holdout_named_by_earlier_filed_developments"] = part["holdout_used_by_earlier_developments"] = earlier
    info(f"hold-out use: this hold-out table was named by {len(earlier)} earlier filed development(s) under this start"
         + (f" ({', '.join(earlier)}); its performance figure is not a first look" if earlier else ""))
    if HEARTBEAT_REQUIRED and L.rules >= 10:
        for h in hold:
            _, _, writes = L.holdout_history((h["bucket"], table_path(g, h)), {version})
            if not writes:
                continue
            born, cut = T(writes[0]), []
            for X in L.chain[1:]:
                if X.led:
                    cut += [(X.epoch, b, x, y) for b, x, y in heartbeat_gaps(X.g, X.rows, Ts(X.led[0]["start"]), Ts(X.led[-1]["end"]))[1]
                            if y > born and gap_closed(X.epoch, b, x, y) is None]
            note(not cut, f"access records written without interruption under the earlier start declarations since the hold-out was written "
                 f"({born:%Y-%m-%d %H:%M:%S}); {len(cut)} gaps"
                 + "".join(f"\n        gap under {e} on {b} {x:%H:%M:%S} to {y:%H:%M:%S}" for e, b, x, y in cut[:5]), "ledger")

    # Completeness of the record, every rule checked from the ledger.
    if not L.core(version, note) and part["complete"]:
        note(False, "the development's opening or filing lies in no sealed segment")
    dis = getattr(L, "_last", {}).get("disposed", {})
    part["dispositions_relied_on"] = sorted(dis)
    part["reads_disposed"] = sum(dis.values())
    part["holdout"] = getattr(L, "_last", {}).get("holdout")
    part["reads_carried_from_earlier_starts"] = dict(zip(("carried", "not_disposed"), getattr(L, "_last", {}).get("carried", (0, 0))))
    w = (Ts(filed["opened_at"]), Ts(filed["filed_at"]))
    ab = [(u, d.get("key") or f"{d.get('schema')}.{d.get('table')}") for u, (_, a0, a1, rec) in sorted(L.abandoned.items())
          if a1 < w[1] for d in rec["data_used_in_development"]]
    part["sources_read_in_abandoned_developments"] = [f"{u}: {k}" for u, k in ab]
    info(f"sources read in abandoned developments before this filing: {len(ab)}"
         + ("; " + ", ".join(f"{k} (in {u})" for u, k in ab)[:400] if ab else ""))
    mine = {(d["bucket"], d.get("key") or f"{d.get('schema')}.{d.get('table')}") for d in entry["data_used_in_development"]}
    other = sorted({f"{u}: {d.get('key') or d.get('schema') + '.' + d.get('table')}" for u, (o2, f2, rec2) in L.devs.items()
                    if u != version and Ts(f2["filed_at"]) < w[1] for d in rec2["data_used_in_development"]
                    if (d["bucket"], d.get("key") or f"{d.get('schema')}.{d.get('table')}") not in mine})
    part["sources_named_by_earlier_developments_only"] = other
    info(f"sources named by earlier filed developments and not by this one: {len(other)}")

    owner = {"inventory/": g["inventory_identity"], "access-evidence/": g["inventory_identity"], "validation/": g["validation_identity"]}
    forged = [r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") == "Success" and r.get("s3_bucket_name") == bucket
              and any(str(r.get("path")).startswith(full(g, bucket, p)) and r["login_name"] != o for p, o in owner.items())]
    refused = [r for r in rows if r["rpc_type"] == "PUT_OBJECT" and r.get("status") != "Success"
               and any(str(r.get("path")).startswith(full(g, bucket, p)) for p in owner)]
    note(not forged, f"inventory, ledger and validation entries written only by their owners ({len(refused)} other attempts refused)")
    n, audit_bad = ledger_audit(store, acc, bucket, model, pending=version, L=L)
    undisposed = [r for r in audit_bad if L.disposition(r) is None]
    info(f"ledger audit from genesis ({g['declared_at'][:19]}) to {(prev_end or '-')[:19]}: {n} data reads, "
         f"{len(audit_bad)} unattributed anywhere, {len(undisposed)} of them not disposed (filed with the outcome)")
    part["ledger_audit_interval"] = [g["declared_at"], prev_end]
    if try_alter:
        d = next(d for d in entry["data_used_in_development"] if d["kind"] == "object")
        until = store.retained_until(d["bucket"], d["key"], d["version_id"])
        if until and until > now():
            st = store.delete_version(d["bucket"], d["key"], d["version_id"])
            note(st == "AccessDenied", f"attempt to remove development data refused ({st}); retained until {until:%Y-%m-%d %H:%M} UTC")
        else:
            info("removal not attempted: the retention lock on the development data has ended")
    part["ledger_audit_unattributed"] = len(audit_bad)
    part["ledger_audit_not_disposed"] = len(undisposed)
    if L.rules >= 11:
        # Outside review, 28 Dec 2026: three true flags hid history that was still unresolved. Said in one place.
        left = part["reads_carried_from_earlier_starts"].get("not_disposed", 0)
        part["history_resolved"] = not undisposed and not left
        info("history: " + ("nothing in the ledgers is left unexplained" if part["history_resolved"] else
                            f"NOT resolved: {len(undisposed)} data reads under this start and {left} carried from earlier ones have no explanation "
                            "and no disposition; a clean result for this development does not clear them"))
        part["closures_relied_on"] = sorted(relied)
        if relied:
            info("relies on accepted closures: " + ", ".join(f"{c:03d}" for c in sorted(relied)))
        # Tenth review, N35: how many hold-outs the model has been given and what has become of them.
        allowed, state, done = g.get("holdout_uses_allowed", HOLDOUT_USES_ALLOWED), {"declared": len(L.declared), "sets_of_rows": 0, "spent": [], "at_the_limit": []}, set()
        for k in sorted(L.declared):
            if k in done:
                continue
            done |= L.group.get(k, {k})
            state["sets_of_rows"] += 1
            users, stray, _ = L.holdout_history(k, {version})
            name = " = ".join(sorted(f"{L.declared[x].get('schema')}.{L.declared[x].get('table')}" for x in L.group.get(k, {k})))
            if stray:
                state["spent"].append(name)
            elif len(users) >= allowed:
                state["at_the_limit"].append(name)
        part["holdouts_of_the_model"] = state
        info(f"hold-outs of the model: {state['declared']} declared, {state['sets_of_rows']} distinct sets of rows, "
             f"{len(state['spent'])} spent, {len(state['at_the_limit'])} used to the limit of {allowed}")
    part["ledger_head_sha256"] = head
    part["_output"] = "".join(f"{m}  {t}\n" for m, t in out)
    public = {k: v for k, v in entry.items() if not k.startswith("_")}
    if export_dir:
        exported["model-record.json"] = json.dumps(public, indent=1).encode()
        exported["code/filed-code.py"] = code_raw
        exported["validation-output.txt"] = part["_output"].encode()
        for name, data in exported.items():
            p = os.path.join(export_dir, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(data)
    return out, part, public


def file_outcome(val, bucket, model, version, part):
    """File the full validation output, then the outcome that closes the session. The outcome carries the
    fingerprints of that output and of the last ledger segment the validation read (eighth review, N28)."""
    text = (part.get("_output") or "").encode()
    okey = f"validation/{model}/{version}.output.txt"
    over, _ = val.put_object(bucket, okey, text)
    body = {"model_id": model, "version": version, "validated_by": val.login, "at": now().isoformat(),
            "validation_code_sha256": validation_code_sha(),
            "parameter_estimation_replicated": part["replicated"], "record_complete": part["complete"] and part["ledger"],
            "ledger_head_sha256": part.get("ledger_head_sha256"),
            "validation_output": {"key": okey, "version_id": over, "sha256": sha256(text)},
            "live_comparison": part.get("live_comparison"),
            "dispositions_relied_on": part.get("dispositions_relied_on", []), "reads_disposed": part.get("reads_disposed", 0),
            "start_declarations": part.get("start_declarations"),
            "reads_carried_from_earlier_starts": part.get("reads_carried_from_earlier_starts"),
            "holdout": part.get("holdout"),
            "holdout_named_by_earlier_filed_developments": part.get("holdout_named_by_earlier_filed_developments", []),
            "holdout_used_by_earlier_developments": part.get("holdout_named_by_earlier_filed_developments", []),
            "sources_read_in_abandoned_developments": part.get("sources_read_in_abandoned_developments", []),
            "sources_named_by_earlier_developments_only": part.get("sources_named_by_earlier_developments_only", []),
            "ledger_audit_unattributed_since_genesis": part.get("ledger_audit_unattributed"),
            "ledger_audit_not_disposed": part.get("ledger_audit_not_disposed"),
            "ledger_clean_since_genesis": part.get("ledger_audit_unattributed") == 0,
            "ledger_audit_interval": part.get("ledger_audit_interval"),
            "history_resolved": part.get("history_resolved"), "closures_relied_on": part.get("closures_relied_on", []),
            "holdouts_of_the_model": part.get("holdouts_of_the_model")}
    val.put_object(bucket, f"validation/{model}/{version}.json", json.dumps(body, indent=1).encode())
    return body


def ledger_audit(store, acc, bucket, model, rows=None, led=None, pending=None, L=None):
    """Every data read since genesis, attributed under the same rules, or listed."""
    L = L or Ledger(store, bucket, model, led, rows)
    bad = [dict(r, named_only_by_unapproved_development=(a.split(" ", 2)[2] if a else None))
           for r, a in L.unattributed({pending} if pending else ())]
    return sum(1 for r in L.rows if is_read(r)), bad

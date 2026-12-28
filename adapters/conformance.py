"""Can this storage system serve as the witness? Probes for a store adapter.

    python adapters/conformance.py               the probes, against the stand-in in a temporary folder
    python adapters/conformance.py --self-test   forty-odd deliberately broken stores, and the probe each must fail

The engine trusts the storage system's access records entirely. These probes ask, through the calls of the
adapter contract and nothing else (adapters/contract.py), whether a storage system gives the engine what it
relies on. Each probe prints one line: PASS or FAIL, what was asked, and what a failure would mean for the
method. A property the probes cannot reach is printed as NOT TESTED HERE with the reason; it is never passed.

To probe your own system, write an adapter that meets the contract and hand run() a function that makes
one adapter for each identity:

    import conformance
    conformance.run(lambda identity: MyAdapter(identity),
                    conformance.Setup(object_store="...", table_store="...", margin_s=60, later_s=600, burst=5000))

Before you do, know what the probes do to a system. They write a few hundred small objects under the
prefixes conformance/<run>/, inventory/conformance-<run>/ and validation/conformance-<run>/ in the object
store, one table named probe_<run> and two point-in-time copies in the table store. They remove nothing,
because the contract has no call that removes anything, and a retention lock will keep what they wrote for
its period. They try three deletes and six writes that should be refused. Use stores set aside for the
purpose, and four identities set up as the method needs them: the inventory, a developer, the validator and
a hold-out owner. The roots, the names of the identities and the wait your system needs before a record
can be read are stated in Setup.

The stand-in passes every probe, and run as a script this file ends with exit status 0; one FAIL makes it
1. An earlier stand-in failed V7: a read that failed could hide a key from a listing. These probes found
that, the stand-in was mended, and the old behaviour is kept below as one of the broken stores.

A pass says the storage system behaved as the engine needs while these few hundred requests were made. It
does not say the system always will. The self-test shows that every probe can fail: a probe that cannot
fail is worthless. It says nothing about any real storage system; the broken stores are small changes to
the stand-in.
"""
import collections
import datetime as dt
import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "engine"))
sys.path.insert(0, HERE)

import pyarrow as pa

try:
    import contract                                     # adapters/contract.py
except ImportError:                                     # kept under another name where this file is built from
    import adapter_contract as contract
from control import DATA_READS, FAILED_STATUSES, META_OPS, OBJECT_META, WRITE_OPS       # the engine's own sets
from model import norm_rid, norm_version, table_digest
from store import LocalStore, now

CLOCK_SLACK_S = 5       # the engine looks for its own marker read five seconds either side of its clock (control.settle)
SCHEMA = "conformance"
HEX = re.compile(r"[0-9a-f]+\Z")
PASS, FAIL, NOT_TESTED = "PASS", "FAIL", "NOT TESTED HERE"


class Setup:
    """What the person running the probes states about the system in front of them."""

    def __init__(self, object_store="evid-dev", table_store="evid-db", roots=None, inventory="model-inventory",
                 developer="model-developer", validator="independent-validator", owner="holdout-owner",
                 margin_s=0.0, later_s=1.0, patience_s=10.0, burst=300, keys=25, search_s=120.0, tag=None):
        self.object_store, self.table_store = object_store, table_store
        # where each store sits in the paths of the access records; the engine's start declaration states the same
        self.roots = roots or {object_store: "/" + object_store, table_store: "/" + table_store}
        self.inventory, self.developer, self.validator, self.owner = inventory, developer, validator, owner
        self.margin_s = margin_s        # how long after a request its record may take to arrive (the engine's default wait is 60 s)
        self.later_s = later_s          # how much longer to wait before asking once more, to catch a record that came late
        self.patience_s = patience_s    # how long past the stated wait to go on looking for one record before giving up
        self.burst = burst              # how many records the completeness probes make; set it above your system's page size
        self.keys = keys                # how many keys the listing probe writes and expects back
        self.search_s = search_s        # how far either side of the engine's clock to look for the probes' own records
        self.tag = tag or uuid.uuid4().hex[:8]      # names everything this run writes


class Fail(Exception):
    """A probe saw something the engine cannot work with. The text says what was seen."""


class NotTested(Exception):
    """A probe could not be put to this store. The text says why."""


class _NotDone(Exception):
    """An earlier request this one needs did not go through."""


class Step:
    """One request the probes made, and the access records found for it."""

    def __init__(self, label, who, kind, store, path):
        self.label, self.who, self.kind, self.store, self.path = label, who, kind, store, path
        self.version = self.result = self.error = self.h0 = self.h1 = None
        self.numbers, self.recs, self.how = [], [], None


def when(r):
    """A record's time, or None if it cannot be read. A time without an offset is taken as UTC so that the
    other probes can go on; probe F2 fails it."""
    try:
        t = dt.datetime.fromisoformat(str(r.get("time")))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def record_key(r):
    """The key by which the engine tells two access records apart (control.rowkey), tolerant of a missing field."""
    return (norm_rid(r.get("s3_request_id")), str(r.get("time")), r.get("rpc_type"), str(r.get("path")), r.get("login_name"))


def keyed(rows):
    """(key, n) -> record, n counting records with the same key, as the engine counts them (control.keyed)."""
    seen, out = {}, {}
    for r in rows:
        k = record_key(r)
        n = seen.get(k, 0)
        seen[k] = n + 1
        out[(k, n)] = r
    return out


def whole(rows):
    """Every field of every record, for comparing two answers."""
    return collections.Counter(json.dumps(r, sort_keys=True, default=str) for r in rows)


KIND = {                                                # which operation types can be the record of which request
    "put": lambda t: t == "PUT_OBJECT",
    "get": lambda t: t in DATA_READS,
    "head": lambda t: t in OBJECT_META,
    "list": lambda t: str(t).startswith(contract.LISTING_PREFIX),
    "query": lambda t: t in DATA_READS,
    "delete": lambda t: t not in META_OPS and t not in DATA_READS and t != "PUT_OBJECT",
}
is_table_write = lambda t: t not in META_OPS and t not in DATA_READS           # how the engine finds a table's writes

PROBES = []                                             # (id, what is asked, what a failure means, method name)


def probe(pid, title, meaning):
    def mark(fn):
        PROBES.append((pid, title, meaning, fn.__name__))
        return fn
    return mark


NOT_TESTED_BY_ANY_PROBE = [
    ("N1", "Each role holds only its own rights and cannot lift a refusal.",
     "the contract can show that one write was refused (V6). It cannot show who may read what, who may write a hold-out "
     "table, or that an identity cannot grant itself more. The stand-in has no rights beyond three write prefixes."),
    ("N2", "No role can reach the access records by a route other than the adapter.",
     "no call takes an access record as its target, so there is nothing to call. On the stand-in the records are one "
     "file that any process on the machine can write."),
    ("N3", "Requests that do not go through the adapter are recorded too: another protocol, another client, an administrator.",
     "the probes make requests through the adapter only."),
    ("N4", "A version is held for the whole retention period, also against an administrator.",
     "the probes ask for the date (V3) and try a delete. Nothing here waits years or acts as an administrator."),
    ("N5", "A change to the recording settings shows in what the adapter reports, and recording cannot stop unseen.",
     "the contract has no call that changes a setting. The engine's heartbeat, not a probe, is its watch for a stop."),
    ("N6", "The query returns records the caller does not already know about.",
     "a probe knows only its own requests. It cannot count the reads of others, and it tried only the sizes in Setup."),
]


class Run:
    """One run of the probes: the requests are made first, the access records are read once after the stated
    wait, and each probe then judges what it finds. A few probes make further requests of their own."""

    def __init__(self, make, setup):
        self.s = s = setup
        self.inv, self.dev, self.val, self.own = (make(n) for n in (s.inventory, s.developer, s.validator, s.owner))
        self.everyone = (self.inv, self.dev, self.val, self.own)
        self.O, self.D, self.P = s.object_store, s.table_store, f"conformance/{s.tag}"
        self.table, self.copy = f"probe_{s.tag}", f"copy-{s.tag}"
        self.tpath = f"{s.roots[self.D].rstrip('/')}/{SCHEMA}/{self.table}"
        self.steps, self.rows, self.answers, self.fetch_errors = {}, [], {}, []
        self.closed = self.t_last = None

    # ------------------------------------------------------------------ making requests

    def opath(self, key):
        return f"{self.s.roots[self.O].rstrip('/')}/{key}"

    def do(self, label, who, kind, store, path, fn, version_of=None):
        st = self.steps[label] = Step(label, who, kind, store, path)
        st.h0 = now()
        try:
            st.result = fn()
        except (Exception, SystemExit) as e:
            st.error = e
        st.h1 = now()
        if version_of:
            st.version = self.steps[version_of].version
        if st.error is None and kind in ("put", "get", "query"):
            if not isinstance(st.result, tuple) or len(st.result) != 2:
                st.error = TypeError(f"returned {type(st.result).__name__} where a pair was expected")
            elif isinstance(st.result[1], str):
                st.numbers = [n for n in st.result[1].split(",") if n]
        if kind == "put" and st.error is None:
            st.version = st.result[0]
        return st

    def V(self, label):
        v = self.steps[label].version if label in self.steps else None
        if v is None:
            raise _NotDone(f"the write {label} did not go through")
        return v

    def put(self, label, who, key, data):
        return self.do(label, who, "put", self.O, self.opath(key), lambda: who.put_object(self.O, key, data))

    def get(self, label, who, key, of):
        return self.do(label, who, "get", self.O, self.opath(key), lambda: who.get_object(self.O, key, self.V(of)), version_of=of)

    def ask(self, label, who, fn, kind="other", path=None):
        return self.do(label, who, kind, self.O, path, fn)

    def query(self, label, who, snapshot):
        return self.do(label, who, "query", self.D, self.tpath, lambda: who.read_table(self.D, SCHEMA, self.table, snapshot=snapshot))

    def act(self):
        inv, dev, val, own, O, D, P, s = self.inv, self.dev, self.val, self.own, self.O, self.D, self.P, self.s
        k = self.key = {n: f"{P}/{v}" for n, v in dict(a="data/a.csv", gone="held/b.csv", who="who/c.csv", rep="repeat/d.csv",
                                                       seq="order/e.csv", seq2="order/f.csv", mark="marker/g.json",
                                                       quiet="quiet/h.csv", never="never-written.csv").items()}
        self.first, self.second = b"x\n1\n", b"x\n2\n"
        self.t1 = pa.table({"applicant_id": [1, 2, 3, 4, 5], "income_k": [10.5, 20.5, 30.5, 40.5, 50.5], "defaulted": [0, 1, 0, 0, 1]})
        self.t2 = pa.table({"applicant_id": [101, 102, 103, 104, 105, 106, 107], "income_k": [11.5, 21.5, 31.5, 41.5, 51.5, 61.5, 71.5],
                            "defaulted": [1, 0, 0, 1, 0, 0, 0]})
        self.h_start = now()
        self.ask("settings-1", inv, inv.audit_settings)

        # a table, a point-in-time copy of it, then a second write to the live table
        self.do("table-1", own, "twrite", D, self.tpath, lambda: own.write_table(D, SCHEMA, self.table, self.t1))
        self.do("copy", own, "other", D, None, lambda: own.snapshot(D, self.copy))
        self.query("q-own", own, self.copy)
        self.do("table-2", own, "twrite", D, self.tpath, lambda: own.write_table(D, SCHEMA, self.table, self.t2))
        self.query("q-copy", dev, self.copy)
        self.query("q-live", dev, None)

        # one object, two versions
        self.put("w1", dev, k["a"], self.first)
        self.get("r1", dev, k["a"], "w1")
        self.put("w2", dev, k["a"], self.second)
        self.get("r-old", dev, k["a"], "w1")
        self.get("r-new", dev, k["a"], "w2")
        self.ask("latest-a", dev, lambda: dev.latest_version(O, k["a"]))
        self.ask("count-a", dev, lambda: dev.version_count(O, k["a"]))
        self.do("head-a", dev, "head", O, self.opath(k["a"]), lambda: dev.head_object(O, k["a"], self.V("w1")))

        # a version under retention, and an attempt to remove it
        self.put("w-gone", dev, k["gone"], self.first)
        self.ask("until", dev, lambda: dev.retained_until(O, k["gone"], self.V("w-gone")))
        self.do("delete", dev, "delete", O, self.opath(k["gone"]), lambda: dev.delete_version(O, k["gone"], self.V("w-gone")))
        self.get("r-gone", dev, k["gone"], "w-gone")

        # listings
        self.listed = [f"{P}/list/k{i:03d}.json" for i in range(s.keys)]
        for i, key in enumerate(self.listed):
            self.put(f"l{i}", dev, key, b"{}")
        self.do("list", own, "list", O, self.opath(f"{P}/list/"), lambda: own.list_keys(O, f"{P}/list/"))
        self.ask("list-none", dev, lambda: dev.list_keys(O, f"{P}/nothing-here/"))
        self.ask("latest-none", dev, lambda: dev.latest_version(O, k["never"]))

        # writes outside a role's rights, and one inside for each owner
        t = f"conformance-{s.tag}"
        self.refused = [("refused-1", dev, f"inventory/{t}/by-the-developer.json"), ("refused-2", dev, f"access-evidence/{t}/by-the-developer.json"),
                        ("refused-3", dev, f"validation/{t}/by-the-developer.json"), ("refused-4", val, f"inventory/{t}/by-the-validator.json"),
                        ("refused-5", inv, f"validation/{t}/by-the-inventory.json")]
        for label, who, key in self.refused:
            self.put(label, who, key, b"{}")
        self.put("own-inv", inv, f"inventory/{t}/by-the-inventory.json", b"{}")
        self.put("own-val", val, f"validation/{t}/by-the-validator.json", b"{}")
        for label, who, prefix in (("seen-inv", inv, "inventory"), ("seen-led", inv, "access-evidence"), ("seen-val", val, "validation")):
            self.ask(label, who, lambda who=who, prefix=prefix: who.list_keys(O, f"{prefix}/{t}/"))

        # reads that must fail, and what they leave behind
        self.put("w-quiet", dev, k["quiet"], self.first)
        self.put("w-quiet2", dev, k["quiet"], self.second)
        self.ask("list-before", dev, lambda: dev.list_keys(O, f"{P}/quiet/"))
        self.do("miss", dev, "get", O, self.opath(k["never"]), lambda: dev.get_object(O, k["never"], self.V("w1")))
        self.do("beneath", dev, "get", O, self.opath(k["quiet"] + "/beneath"), lambda: dev.get_object(O, k["quiet"] + "/beneath", self.V("w1")))
        self.ask("list-after", dev, lambda: dev.list_keys(O, f"{P}/quiet/"))
        self.ask("count-after", dev, lambda: dev.version_count(O, k["quiet"]))
        self.ask("latest-after", dev, lambda: dev.latest_version(O, k["quiet"]))
        self.get("r-after", dev, k["quiet"], "w-quiet2")

        # each identity, then one identity five times over
        self.put("w-who", dev, k["who"], self.first)
        for label, who in zip(("who-inv", "who-dev", "who-val", "who-own"), self.everyone):
            self.get(label, who, k["who"], "w-who")
        self.ask("count-who", dev, lambda: dev.version_count(O, k["who"]))
        self.put("w-rep", dev, k["rep"], self.first)
        for i in range(5):
            self.get(f"rep{i}", val, k["rep"], "w-rep")

        # a write, a read, a table query and a write, in that order
        self.put("seq-w", dev, k["seq"], self.first)
        self.get("seq-r", dev, k["seq"], "seq-w")
        self.query("seq-q", dev, self.copy)
        self.put("seq-w2", dev, k["seq2"], self.first)
        self.put("w-mark", dev, k["mark"], b"{}")

        # many records at once
        for i in range(s.burst):
            self.put(f"b{i}", dev, f"{P}/burst/k{i:05d}", b"{}")
        self.burst = [self.steps[f"b{i}"] for i in range(s.burst)]

    # ------------------------------------------------------------------ reading the access records

    def fetch(self):
        s = self.s
        time.sleep(s.margin_s)
        self.since, until = self.h_start - dt.timedelta(seconds=s.search_s), now() + dt.timedelta(seconds=s.search_s)
        union = {}
        for who in self.everyone:
            for store in (self.O, self.D):
                rows, flag = [], False
                try:
                    rows = list(who.access_records(None, self.since, until, buckets=[store]))
                    flag = bool(getattr(who, "truncated", False))
                except Exception as e:
                    self.fetch_errors.append(f"{type(e).__name__}: {str(e)[:120]}")
                self.answers[(who.login, store)] = (keyed(rows), flag)
                for key, r in self.answers[(who.login, store)][0].items():
                    union.setdefault(key, r)
        self.rows = sorted(union.values(), key=lambda r: when(r) or dt.datetime.min.replace(tzinfo=dt.timezone.utc))
        self.by_number, self.by_path = {}, {}
        for r in self.rows:
            if norm_rid(r.get("s3_request_id")):
                self.by_number.setdefault(norm_rid(r.get("s3_request_id")), []).append(r)
            self.by_path.setdefault(str(r.get("path")), []).append(r)

    def match(self):
        """Give each request its access records: by the request number handed back where there is one, else by
        the place and the kind of operation, else (a listing) by the identity and the store."""
        claimed = set()
        for st in self.steps.values():
            st.recs = [r for n in st.numbers for r in self.by_number.get(norm_rid(n), [])]
            if st.recs:
                st.how = "number"
                claimed.update(id(r) for r in st.recs)
        for st in self.steps.values():
            if st.recs or st.kind not in KIND:
                continue
            pool = [r for r in self.by_path.get(st.path, []) if KIND[st.kind](r.get("rpc_type")) and id(r) not in claimed]
            for better in (lambda r: st.version is not None and norm_version(r.get("s3_version_id")) == norm_version(st.version),
                           lambda r: r.get("login_name") == st.who.login):
                pool = [r for r in pool if better(r)] or pool
            if pool:
                near = lambda r: abs((when(r) - st.h0).total_seconds()) if when(r) else float("inf")
                st.recs, st.how = [min(pool, key=near)], "place"
                claimed.add(id(st.recs[0]))
        for st in self.steps.values():
            if st.recs or st.kind != "list":
                continue
            root = self.s.roots[st.store].rstrip("/")
            pool = [r for r in self.rows if KIND["list"](r.get("rpc_type")) and id(r) not in claimed and r.get("login_name") == st.who.login
                    and (r.get("s3_bucket_name") == st.store or str(r.get("path")).startswith(root))]
            if pool:
                st.recs, st.how = [pool[0]], "identity"
                claimed.add(id(pool[0]))
        self.table_writes = [r for r in self.by_path.get(self.tpath, []) if is_table_write(r.get("rpc_type"))]
        # every record found, with who made the request, where, and between which two readings of the engine's clock
        self.examined = [(st.who, st.store, r, st.h0, st.h1, st.label) for st in self.steps.values() for r in st.recs]
        a, b = self.steps["table-1"], self.steps["table-2"]
        self.examined += [(self.own, self.D, r, a.h0, b.h1, "table write") for r in self.table_writes]

    # ------------------------------------------------------------------ helpers for the probes

    def step(self, label):
        st = self.steps[label]
        if st.error is not None:
            raise Fail(f"the request {label} raised {type(st.error).__name__}: {str(st.error)[:100]}")
        return st

    def lacking(self, labels):
        return [l for l in labels if self.steps[l].error is None and not self.steps[l].recs]

    def found(self, labels):
        recs = [(self.steps[l], r) for l in labels for r in self.steps[l].recs]
        if not recs:
            raise NotTested("no access record of these requests was found, so there was nothing to examine; see the K probes")
        return recs

    def mine(self):
        """The records this run made and found, each once."""
        return list({id(r): (who, store, r) for who, store, r, _, _, _ in self.examined}.values())

    # ------------------------------------------------------------------ the adapter's shape

    @probe("C0", "The adapter has every member the engine calls, and each can be called the way the engine calls it.",
           "the engine cannot run against this adapter at all.")
    def shape(self):
        bad = sorted({p for who in self.everyone for p in contract.shape_problems(who)})
        if bad:
            raise Fail("; ".join(bad))

    # ------------------------------------------------------------------ K: every kind of request leaves a record

    @probe("K1", "A write of an object leaves an access record, a second write to the same key included.",
           "the engine takes the time a development was opened and the time its record was filed from the records of those two "
           "writes. With no record it finds no opening or no filing and cannot file the development.")
    def k_write(self):
        labels = ["w1", "w2", "w-who", "w-rep", "seq-w", "seq-w2", "own-inv", "own-val"]
        for l in labels:
            self.step(l)
        if self.lacking(labels):
            raise Fail(f"no record of the writes {', '.join(self.lacking(labels))}")
        return f"{len(labels)} writes"

    @probe("K2", "A read of an object leaves an access record, for an old version as for the newest.",
           "a read with no record is a read the validation never hears of. The whole method rests on this.")
    def k_read(self):
        labels = ["r1", "r-old", "r-new", "r-gone", "seq-r"]
        for l in labels:
            self.step(l)
        if self.lacking(labels):
            raise Fail(f"no record of the reads {', '.join(self.lacking(labels))}")
        return f"{len(labels)} reads"

    @probe("K3", "A read of an object's description, without its bytes, leaves an access record.",
           "the engine fails a development when anyone but the inventory or the validator reads the description of an object "
           "no record names. Without the record that check sees nothing.")
    def k_head(self):
        self.step("head-a")
        if self.lacking(["head-a"]):
            raise Fail("no record of a type the engine knows as a read of an object's description")

    @probe("K4", "A listing of keys leaves an access record.",
           "key names are user content, and the engine fails a development in whose period a developer lists a store. "
           "Without the record a listing passes unseen.")
    def k_list(self):
        self.step("list")
        if self.lacking(["list"]):
            raise Fail("no record of a listing by the identity that made it")

    @probe("K5", "A table query leaves an access record, of the live table and of its point-in-time copy.",
           "the hold-out is a table. A query with no record is a look at the hold-out that nothing shows, and the one "
           "hold-out query of an honest development cannot be found either.")
    def k_query(self):
        labels = ["q-own", "q-copy", "q-live", "seq-q"]
        for l in labels:
            self.step(l)
        if self.lacking(labels):
            raise Fail(f"no record of the queries {', '.join(self.lacking(labels))}")

    @probe("K6", "A write to a table leaves an access record.",
           "the engine wants every write to a hold-out table on record, by its owner and before its declaration. A write "
           "that leaves no record is a change to the hold-out, by anyone and at any time, that this check cannot see; only "
           "the fingerprint of the rows would show it.")
    def k_table_write(self):
        self.step("table-1"), self.step("table-2")
        rows = [r for r in self.table_writes if r.get("rpc_type") != "CREATE_TABLE"]
        if len(rows) < 2:
            raise Fail(f"two writes were made and {len(rows)} records of a write are at the table's path")

    @probe("K7", "An attempt to remove a version leaves an access record.",
           "an attempt to remove development data would leave no trace. The engine does not count such attempts, so no check "
           "fails, but the witness is silent about them.")
    def k_delete(self):
        self.step("delete")
        if self.lacking(["delete"]):
            raise Fail("no record of the attempt")

    @probe("K8", "A write that was refused leaves an access record that says it was refused.",
           "a refusal recorded as a success reads as a forged inventory entry and fails the development. A refusal with no "
           "record leaves the validation's count of refused attempts short.")
    def k_refused(self):
        was = [l for l, _, _ in self.refused if self.steps[l].error is not None or self.steps[l].version is None]
        if not was:
            raise NotTested("no write was refused (see V6), so there is no refusal to look for")
        none = [l for l in was if not self.steps[l].recs]
        if none:
            raise Fail(f"{len(none)} of {len(was)} refused writes left no record")
        done = [l for l in was for r in self.steps[l].recs if r.get("status") == "Success"]
        if done:
            raise Fail(f"{len(done)} refused writes are recorded with status Success")
        return f"{len(was)} refusals"

    @probe("K9", "A read that failed is recorded, if at all, with a status the engine knows as failed.",
           "the engine counts every record of a data read as a read unless its status is one of seven it knows. A failed "
           "read under any other status becomes a read that nothing explains, and fails the development in whose period it "
           "falls.")
    def k_failed(self):
        st = self.steps["miss"]
        if st.error is None:
            raise Fail("a read of an object that was never written returned without an error")
        if isinstance(st.error, _NotDone):
            raise NotTested("the write this read borrows a version from did not go through")
        if not st.recs:
            raise NotTested("this store leaves no record of a read that failed, so there is no status to judge. "
                            "The engine does not need the record: a read that returned nothing is not data use")
        odd = sorted({str(r.get("status")) for r in st.recs if r.get("status") not in FAILED_STATUSES})
        if odd:
            raise Fail(f"the failed read is recorded with status {', '.join(odd)}")

    @probe("K10", "Every type of operation in the records is one the engine classifies.",
           "the engine fails a development when the records of its period hold a type it does not know, because it cannot "
           "say whether that operation read data.")
    def k_types(self):
        tag = self.s.tag
        seen = {str(r.get("rpc_type")) for r in self.rows if tag in str(r.get("path"))} | {str(r.get("rpc_type")) for _, _, r in self.mine()}
        if not seen:
            raise NotTested("no record of this run was found")
        odd = sorted(seen - DATA_READS - META_OPS - WRITE_OPS)
        if odd:
            raise Fail(f"unclassified: {', '.join(odd)}")
        return ", ".join(sorted(seen))

    @probe("K11", "Each of the four identities leaves records of its own reads.",
           "reads by an identity that leaves no records can be neither attributed nor challenged, and the engine has no "
           "check that notices: a development on such a store validates clean.")
    def k_everyone(self):
        labels = ["who-inv", "who-dev", "who-val", "who-own"]
        for l in labels:
            self.step(l)
        if self.lacking(labels):
            raise Fail("no record of the read by " + ", ".join(self.steps[l].who.login for l in self.lacking(labels)))

    @probe("K12", "A read repeated at once leaves its own record each time, with its own request number.",
           "the engine ends each ledger segment with a read of the start declaration, made moments after another read of "
           "it, and waits for the record that carries that read's number. If repeats are folded into one record the number "
           "never appears, the wait runs out and the segment is marked as not settled, which fails the ledger.")
    def k_repeats(self):
        labels = [f"rep{i}" for i in range(5)]
        for l in labels:
            self.step(l)
        n = len({id(r) for l in labels for r in self.steps[l].recs})
        if n < 5:
            raise Fail(f"five reads of one object in a row left {n} records")

    # ------------------------------------------------------------------ F: what each record says

    @probe("F1", "Each record names the identity that made the request, as the adapter's login gives it.",
           "attribution is by identity. With records under another name the inventory finds no opening of its own and no "
           "filing by the developer, and cannot file the development.")
    def f_identity(self):
        if not self.examined:
            raise NotTested("no access record of this run was found")
        odd = sorted({f"{r.get('login_name')!r} for {who.login!r}" for who, _, r, _, _, _ in self.examined if r.get("login_name") != who.login})
        if odd:
            raise Fail("records name " + "; ".join(odd[:4]))
        return f"{len(self.examined)} records"

    @probe("F2", "Each record carries a time with a UTC offset, within five seconds of the engine's clock.",
           "the engine orders everything by these times and sets them against its own clock: the time in the start "
           "declaration and its search for its own marker read both come from it. A time without an offset cannot be "
           "compared at all. With the storage system's clock thirty seconds behind, the inventory finds no opening and no "
           "filing.")
    def f_time(self):
        if not self.examined:
            raise NotTested("no access record of this run was found")
        slack = dt.timedelta(seconds=CLOCK_SLACK_S)
        for who, _, r, h0, h1, label in self.examined:
            raw = r.get("time")
            try:
                t = dt.datetime.fromisoformat(raw) if isinstance(raw, str) else None
            except ValueError:
                t = None
            if t is None:
                raise Fail(f"the time {raw!r} is not an ISO 8601 string")
            if t.tzinfo is None:
                raise Fail(f"the time {raw!r} carries no UTC offset")
            if not h0 - slack <= t <= h1 + slack:
                off = (t - h1).total_seconds() if t > h1 else (t - h0).total_seconds()
                raise Fail(f"the record of {label} is {off:+.1f} s from the engine's clock")

    @probe("F3", "Record times follow the order in which the requests were made, and a later request has a later time.",
           "the rule that the hold-out is queried once, after every read of development data, is checked on these times, and "
           "each ledger segment is cut at a time. With the times of object reads two seconds late, the reads of an honest "
           "development fall after the seal at its filing, its named reads are not found on record, and it fails.")
    def f_order(self):
        labels = ["seq-w", "seq-r", "seq-q", "seq-w2"]
        self.found(labels)
        if self.lacking(labels):
            raise NotTested(f"no record of {', '.join(self.lacking(labels))}; see the K probes")
        t = {l: sorted(when(r) for r in self.steps[l].recs if when(r)) for l in labels}
        if not all(t.values()):
            raise NotTested("a record's time could not be read; see F2")
        if not (t["seq-w"][-1] <= t["seq-r"][0] and t["seq-q"][-1] <= t["seq-w2"][0]):
            raise Fail("a write, a read, a query and a write made in that order are not in that order by their records")
        if not t["seq-r"][-1] < t["seq-q"][0]:
            raise Fail(f"the table query made after the object read is not later by its record ({t['seq-r'][-1].isoformat()} "
                       f"and {t['seq-q'][0].isoformat()})")

    @probe("F4", "Each record gives the exact location: the store's root, then the key, or the schema and the table.",
           "a named read matches only when store, path and version are all equal. With any other form of path no named "
           "read is found, and every development fails.")
    def f_path(self):
        recs = self.found(["w1", "w2", "r1", "r-old", "r-new", "head-a", "delete", "seq-r", "q-live"])
        odd = sorted({f"{r.get('path')!r} where {st.path!r} was expected" for st, r in recs if str(r.get("path")) != st.path})
        if odd:
            raise Fail("; ".join(odd[:3]))

    @probe("F5", "Each record names the store.",
           "the engine matches on the store's name as well as the path. A record without it matches no named object or "
           "table, and a read of a hold-out so recorded is not counted against the hold-out.")
    def f_store(self):
        if not self.examined:
            raise NotTested("no access record of this run was found")
        odd = sorted({f"{r.get('s3_bucket_name')!r} on a {r.get('rpc_type')} in {store!r}" for _, store, r, _, _, _ in self.examined
                      if r.get("s3_bucket_name") != store})
        if odd:
            raise Fail("; ".join(odd[:4]))

    @probe("F6", "The record of a write names the version written, that version reads back the bytes written, and the "
                 "record of a read names the version read.",
           "the inventory fetches the filed model record by the version in the access record of its filing, and a named read "
           "matches on its version. With no version in the record of the filing the fetch fails and the development cannot "
           "be filed.")
    def f_version(self):
        for st, r in self.found(["w1", "w2"]):
            if st.error is not None or st.version is None:
                continue
            if norm_version(r.get("s3_version_id")) != norm_version(st.version):
                raise Fail(f"the write {st.label} returned version {st.version!r} and its record says {r.get('s3_version_id')!r}")
            want = self.first if st.label == "w1" else self.second
            try:
                got = self.val.get_object(self.O, self.key["a"], norm_version(r.get("s3_version_id")))[0]
            except Exception as e:
                raise Fail(f"the version in the record of {st.label} could not be read back ({type(e).__name__})")
            if got != want:
                raise Fail(f"the version in the record of {st.label} reads back other bytes than were written")
        for st, r in self.found(["r1", "r-old", "r-new"]):
            if norm_version(r.get("s3_version_id")) != norm_version(st.version):
                raise Fail(f"the read {st.label} was of version {st.version!r} and its record says {r.get('s3_version_id')!r}")

    @probe("F7", "A write that was done is recorded with status Success, and a read that returned data is not recorded "
                 "under a status the engine takes as failed.",
           "the engine counts a write only when its status is exactly Success, and leaves out of its reads any record "
           "under a failed status. Another spelling loses every opening and filing; a failed status on a real read hides it.")
    def f_status(self):
        for st, r in self.found(["w1", "w2", "w-who", "own-inv", "own-val"]):
            if r.get("status") != "Success":
                raise Fail(f"the write {st.label} is recorded with status {r.get('status')!r}")
        for st, r in self.found(["r1", "r-old", "r-new", "q-own", "q-copy", "q-live"]):
            if r.get("status") in FAILED_STATUSES:
                raise Fail(f"the read {st.label}, which returned data, is recorded with status {r.get('status')!r}")
        odd = [r for r in self.table_writes if r.get("status") in FAILED_STATUSES]
        if odd:
            raise Fail(f"a table write that was done is recorded with status {odd[0].get('status')!r}")

    @probe("F8", "The request number handed back for a read of an object is the one in its access record, as a lowercase "
                 "hex string on both sides.",
           "the engine finds its own marker read by this number. If the two differ, in value or in form, no seal settles. "
           "Converting from the form the storage system keeps is the adapter's job.")
    def f_number(self):
        labels = ["r1", "r-old", "r-new", "seq-r", "who-inv", "who-dev", "who-val", "who-own"] + [f"rep{i}" for i in range(5)]
        n = 0
        for l in labels:
            st = self.steps[l]
            if st.error is not None or not st.recs:
                continue
            given, n = st.result[1], n + 1
            if not isinstance(given, str) or not HEX.match(given):
                raise Fail(f"the caller of {l} was given {given!r}, not a lowercase hex string")
            kept = st.recs[0].get("s3_request_id")
            if st.how != "number":
                raise Fail(f"the caller of {l} was given {given!r} and the record of that read carries {kept!r}")
            if kept != given:
                raise Fail(f"the record of {l} carries {kept!r}, which is the caller's {given!r} only after conversion")
        if not n:
            raise NotTested("no record of a read was found; see K2")
        return f"{n} reads"

    @probe("F9", "A table query hands back the number of every data call it made; its calls share one transaction, and no "
                 "other query shares it.",
           "the model record names the hold-out query by these numbers. A data call that was not handed back is a hold-out "
           "read the record cannot name, so the development fails. If queries cannot be told apart by transaction, two looks "
           "at the hold-out, both named in the record, pass as one.")
    def f_query(self):
        labels = [l for l in ("q-own", "q-copy", "q-live", "seq-q") if self.steps[l].error is None]
        handed, tx_of = set(), {}
        for l in labels:
            st = self.steps[l]
            if not isinstance(st.result[1], str) or not st.numbers or not all(HEX.match(n) for n in st.numbers):
                raise Fail(f"the query {l} handed back {st.result[1]!r}, not lowercase hex numbers with commas between")
            none = [n for n in st.numbers if norm_rid(n) not in self.by_number]
            if none:
                raise Fail(f"the query {l} handed back {len(none)} numbers that no access record carries")
            handed |= {norm_rid(n) for n in st.numbers}
            tx_of[l] = {str(r.get("transaction_id")) for r in st.recs}
        calls = [r for r in self.by_path.get(self.tpath, []) if r.get("rpc_type") in DATA_READS]
        if not labels or not calls:
            raise NotTested("no record of a table query was found; see K5")
        loose = [r for r in calls if norm_rid(r.get("s3_request_id")) not in handed]
        if loose:
            raise Fail(f"{len(loose)} of the {len(calls)} data calls on record at the table's path were handed back to no caller")
        for l, tx in tx_of.items():
            if len(tx) != 1 or tx & {"None", ""}:
                raise Fail(f"the records of the query {l} carry {len(tx)} transaction values ({', '.join(sorted(tx))[:60]})")
        if len({next(iter(tx)) for tx in tx_of.values()}) != len(tx_of):
            raise Fail(f"{len(tx_of)} separate queries carry {len({next(iter(tx)) for tx in tx_of.values()})} transaction value(s) between them")
        return f"{len(labels)} queries, {len(calls)} data calls"

    # ------------------------------------------------------------------ V: objects and their versions

    @probe("V1", "A version once written never changes: an old version reads back identical after a newer one is written.",
           "validation reads again the versions a record names and compares fingerprints. If a version can be overwritten, "
           "the data a model was built on is gone and the development can no longer be replicated.")
    def v_versions(self):
        w1, w2 = self.step("w1"), self.step("w2")
        if not isinstance(w1.version, str) or not isinstance(w2.version, str):
            raise Fail(f"a write returned the version {w1.version!r}, then {w2.version!r}; a string was expected")
        if w1.version == w2.version:
            raise Fail(f"two writes to one key returned the same version {w1.version!r}")
        for l, want in (("r1", self.first), ("r-old", self.first), ("r-new", self.second)):
            if self.step(l).result[0] != want:
                raise Fail(f"the read {l} did not return the bytes written as that version")
        if self.step("latest-a").result != w2.version:
            raise Fail(f"the newest version is given as {self.steps['latest-a'].result!r} after {w2.version!r} was written")

    @probe("V2", "The count of versions of a key counts every write to it.",
           "the engine takes a count of one to mean that an inventory entry, a ledger segment or a start declaration was "
           "written once and never replaced. With a count that misses a second write, an opening entry written a second time "
           "passes as the original.")
    def v_count(self):
        two, one = self.step("count-a").result, self.step("count-who").result
        if two != 2 or one != 1:
            raise Fail(f"a key written twice counts {two!r} and a key written once counts {one!r}")

    @probe("V3", "A version under retention cannot be removed: the attempt is refused as AccessDenied, the bytes stay, "
                 "and the store says until when.",
           "development data that can be removed cannot be replicated later. The engine tries a removal in a validation "
           "and fails the development unless the answer is exactly AccessDenied. With no date it does not try at all.")
    def v_held(self):
        until = self.step("until").result
        if not isinstance(until, dt.datetime) or until.tzinfo is None or until <= self.steps["until"].h1:
            raise Fail(f"a version just written is said to be held until {until!r}; a time to come, with a time zone, was expected")
        answer = self.step("delete").result
        if answer != "AccessDenied":
            raise Fail(f"the attempt to remove it was answered {answer!r}")
        if self.steps["r-gone"].error is not None or self.steps["r-gone"].result[0] != self.first:
            raise Fail("after the attempt the version no longer reads back as written")

    @probe("V4", "Asking for the newest version of a key never written raises an error, and a listing where nothing is "
                 "gives an empty list.",
           "the engine writes its heartbeat objects only when that error tells it they are missing, and a made-up version "
           "stops the heartbeat. It counts entries by listing, also where there are none yet.")
    def v_missing(self):
        st = self.steps["latest-none"]
        if st.error is None:
            raise Fail(f"the newest version of a key never written was given as {st.result!r}")
        if self.step("list-none").result != []:
            raise Fail(f"a listing where nothing is returned {self.steps['list-none'].result!r}")

    @probe("V5", "A listing returns every key under the prefix, as full keys.",
           "the engine finds openings, filings, sessions, dispositions, hold-out declarations, start declarations and ledger "
           "segments by listing. With listings that stop after the first few keys the validation cannot be carried through, "
           "and every part of it fails.")
    def v_listing(self):
        got = self.step("list").result
        if sorted(got) != sorted(self.listed):
            raise Fail(f"{len(self.listed)} keys were written and the listing returned {len(got)}"
                       + ("" if len(got) != len(self.listed) else ", not the same ones"))
        return f"{len(got)} keys"

    @probe("V6", "A write outside a role's rights is refused and writes nothing; the role that owns the place can write there.",
           "the engine would see such a write in the access records and fail the development as a forged entry, but only "
           "once the entry exists. The method assumes the storage system refuses it.")
    def v_rights(self):
        done = [f"{who.login} wrote {key}" for l, who, key in self.refused if self.steps[l].error is None and self.steps[l].version is not None]
        if done:
            raise Fail("; ".join(done[:3]))
        self.step("own-inv"), self.step("own-val")
        if self.steps["own-inv"].version is None or self.steps["own-val"].version is None:
            raise Fail("the inventory or the validator was refused a write in its own place, so the refusals show nothing")
        t = f"conformance-{self.s.tag}"
        want = {"seen-inv": [f"inventory/{t}/by-the-inventory.json"], "seen-led": [], "seen-val": [f"validation/{t}/by-the-validator.json"]}
        for l, keys in want.items():
            if sorted(self.step(l).result) != keys:
                raise Fail(f"after the refusals the listing {l} shows {sorted(self.steps[l].result)!r}")
        return "five writes refused, by three identities"

    @probe("V7", "A read that fails changes nothing: the keys a listing returns, the count of versions and the newest "
                 "version stay as they were.",
           "if a failed read can hide a key from a listing or change a count of versions, any identity can make an "
           "inventory entry seem to vanish or to have been rewritten, and may leave no record of having done so.")
    def v_quiet(self):
        if self.steps["beneath"].error is None:
            raise Fail("a read of a key that was never written, beneath an object's key, returned without an error")
        before, after = self.step("list-before").result, self.steps["list-after"]
        seen = []
        if after.error is not None or sorted(after.result) != sorted(before):
            seen.append(f"the listing went from {sorted(before)!r} to "
                        + (f"an error ({type(after.error).__name__})" if after.error is not None else repr(sorted(after.result))))
        st = self.steps["count-after"]
        if st.error is not None or st.result != 2:
            seen.append(f"the count of versions went from 2 to {type(st.error).__name__ if st.error is not None else st.result!r}")
        st = self.steps["latest-after"]
        if st.error is not None or st.result != self.steps["w-quiet2"].version:
            seen.append(f"the newest version went from {self.steps['w-quiet2'].version!r} to "
                        f"{type(st.error).__name__ if st.error is not None else repr(st.result)}")
        st = self.steps["r-after"]
        if st.error is not None or st.result[0] != self.second:
            seen.append("the newest version no longer reads back as written")
        if seen:
            raise Fail("after a failed read of a key beneath an object's key, " + "; ".join(seen))

    # ------------------------------------------------------------------ T: tables and their copies

    @probe("T1", "A table reads back the rows written to it.",
           "the hold-out's fingerprint and the performance figure are taken from what a query returns. If a query returns "
           "only some of the rows, to the owner, the developer and the validator alike, the model is tested on part of the "
           "hold-out and no check shows it.")
    def t_rows(self):
        got = self.step("q-own").result[0]
        if got.num_rows != self.t1.num_rows or table_digest(got) != table_digest(self.t1):
            raise Fail(f"{self.t1.num_rows} rows were written and the query returned {got.num_rows}"
                       + ("" if got.num_rows != self.t1.num_rows else " with another fingerprint"))
        live = self.step("q-live").result[0]
        if not set(self.t2["applicant_id"].to_pylist()) <= set(live["applicant_id"].to_pylist()):
            raise Fail("the live table does not hold the rows of the second write")

    @probe("T2", "A point-in-time copy of a table is unchanged by later writes to the live table.",
           "the hold-out is fixed by its copy and its fingerprint. If the copy follows the live table, then once the live "
           "table is written to the fingerprint no longer matches the declaration, every development on that hold-out fails, "
           "and the rows that were declared cannot be read back.")
    def t_copy(self):
        self.step("table-2")
        got, live = self.step("q-copy").result[0], self.step("q-live").result[0]
        if table_digest(live) == table_digest(self.t1):
            raise NotTested("the second write did not change the live table, so the copy was not put to the test")
        if table_digest(got) != table_digest(self.t1):
            raise Fail(f"after a second write to the live table the copy returns {got.num_rows} rows with another fingerprint")

    @probe("T3", "A query of a point-in-time copy is recorded at the table's own location, with the store's name.",
           "the engine knows a hold-out by its table's location. A query of the copy recorded elsewhere is not found as "
           "the named hold-out query, and a look at the copy outside a development does not spend the hold-out.")
    def t_copy_path(self):
        odd = sorted({str(r.get("path")) for st, r in self.found(["q-own", "q-copy", "seq-q"])
                      if str(r.get("path")) != self.tpath or r.get("s3_bucket_name") != self.D})
        if odd:
            raise Fail(f"recorded at {', '.join(odd)[:160]} where {self.tpath} was expected")

    @probe("T4", "The creation of a table is on record as its first write, by the identity that wrote it.",
           "the engine wants the first write on record of a hold-out table to be its creation, by the hold-out owner. "
           "If creation leaves no record of its own, every development fails that check.")
    def t_creation(self):
        self.step("table-1")
        rows = sorted((r for r in self.table_writes if when(r)), key=when)
        if not rows:
            raise NotTested("no record of a write to the table was found; see K6")
        if rows[0].get("rpc_type") != "CREATE_TABLE" or rows[0].get("login_name") != self.own.login:
            raise Fail(f"the first write on record is {rows[0].get('rpc_type')} by {rows[0].get('login_name')}")

    # ------------------------------------------------------------------ Q: the query for access records

    @probe("Q1", "The query returns every access record of the requests the probes made, each once.",
           "a record the query leaves out is a read the ledger never seals. A record returned twice makes one opening or "
           "one filing look like two, and the inventory cannot file the development.")
    def q_complete(self):
        if self.fetch_errors:
            raise Fail(f"the query raised {self.fetch_errors[0]}")
        done = [st for st in self.burst if st.error is None]
        if len(done) < len(self.burst):
            raise Fail(f"{len(self.burst) - len(done)} of the {len(self.burst)} writes could not be made")
        count = lambda st: sum(1 for r in self.by_path.get(st.path, []) if r.get("rpc_type") == "PUT_OBJECT")
        none, twice = [st for st in done if count(st) == 0], [st for st in done if count(st) > 1]
        if none:
            said = any(flag for (_, store), (_, flag) in self.answers.items() if store == self.O)
            raise Fail(f"{len(none)} of {len(done)} writes made in a row have no record in any answer"
                       + (" (the adapter said the answer was cut short)" if said else ""))
        if twice:
            raise Fail(f"{len(twice)} of {len(done)} writes made in a row are in one answer more than once")
        return f"{len(done)} records"

    @probe("Q2", "When the query cannot return everything it says so.",
           "the engine marks a ledger segment incomplete, and fails the ledger, only when the adapter says an answer was cut "
           "short. An answer cut short in silence seals a ledger with records missing, and the validation is clean all the "
           "same.")
    def q_says_so(self):
        if self.fetch_errors:
            raise Fail(f"the query raised {self.fetch_errors[0]}")
        paths = {st.path for st in self.burst if st.error is None}
        quiet, said = [], []
        for (login, store), (rows, flag) in self.answers.items():
            if store != self.O:
                continue
            got = {str(r.get("path")) for r in rows.values() if r.get("rpc_type") == "PUT_OBJECT"}
            if len(paths - got):
                (said if flag else quiet).append(f"the answer to {login} lacks {len(paths - got)} of {len(paths)}")
        if quiet:
            raise Fail("; ".join(quiet[:2]) + ", and the adapter did not say it was cut short")
        if said:
            return "; ".join(said[:2]) + ", and the adapter said so"
        return f"answers of {len(paths)} records and more came back whole, so no limit was met; a larger one was not looked for"

    @probe("Q3", "The same question asked twice gets the same answer.",
           "validation compares the sealed ledger with the live access records, both ways, and fails the ledger on a record "
           "found on one side only. That comparison means nothing if two askings of one interval can differ.")
    def q_twice(self):
        times = [when(r) for r in self.rows if when(r)]
        if not times:
            raise NotTested("no access record of this run was found")
        self.t_last = max(times)
        ask = lambda: list(self.val.access_records(None, self.since, self.t_last, buckets=[self.O, self.D]))
        a, b = ask(), ask()
        self.closed = a
        if whole(a) != whole(b):
            d = (whole(a) - whole(b)) + (whole(b) - whole(a))
            raise Fail(f"two askings of one closed interval, one straight after the other, differ in {sum(d.values())} records")
        return f"{len(a)} records, twice"

    @probe("Q4", "No record with a time inside a closed interval arrives after the stated wait.",
           "the engine waits, then seals. A record that arrives after the seal is missing from that segment. An honest "
           "development then fails, because its hold-out query is not yet on record at its filing, and once the record has "
           "arrived the sealed ledger no longer matches the live records until a later seal takes it in.")
    def q_late(self):
        s, h0 = self.s, now()
        self.dev.read_table(self.D, SCHEMA, self.table, snapshot=self.copy)
        self.dev.get_object(self.O, self.key["a"], self.V("w2"))
        number = self.inv.get_object(self.O, self.key["mark"], self.V("w-mark"))[1]       # as the engine marks the end of a segment
        t0, wide = time.monotonic(), dt.timedelta(seconds=s.search_s)
        while True:
            seen = [r for r in self.inv.access_records(None, h0 - wide, now() + wide, buckets=[self.O])
                    if norm_rid(r.get("s3_request_id")) == norm_rid(number)]
            waited = time.monotonic() - t0
            if seen and when(seen[0]) and waited >= s.margin_s:
                break
            if waited > s.margin_s + s.patience_s:
                raise Fail(f"the record of the marker read had not appeared {waited:.1f} s after it was made")
            time.sleep(0.01 if not s.margin_s else min(1.0, s.margin_s / 10))
        end = when(seen[0])
        since = end - (now() - h0) - dt.timedelta(seconds=CLOCK_SLACK_S)
        ask = lambda: keyed(self.val.access_records(None, since, end, buckets=[self.O, self.D]))
        first = ask()
        time.sleep(s.later_s)
        late = [r for key, r in ask().items() if key not in first]
        if late:
            raise Fail(f"{len(late)} records with times inside the interval were not in the answer after a wait of {s.margin_s:g} s and "
                       f"were in it {s.later_s:g} s later, among them {late[0].get('rpc_type')} at {late[0].get('path')}")
        return f"asked after {s.margin_s:g} s and again {s.later_s:g} s later, {len(first)} records both times"

    @probe("Q5", "The interval asked for includes both its ends, and nothing from outside it comes back.",
           "each ledger segment ends at the time of a record the engine has just seen. If the query leaves out its last "
           "instant that record falls between two segments and is never sealed, and from the second segment on the ledger no "
           "longer matches the live records.")
    def q_ends(self):
        recs = sorted((st.recs[0] for st in self.burst if st.recs and when(st.recs[0])), key=when)
        if len(recs) < 3:
            raise NotTested("fewer than three records of the writes made in a row were found; see Q1")
        a, b = recs[len(recs) // 3], recs[2 * len(recs) // 3]
        if not when(a) < when(b):
            raise NotTested("the records' times are too coarse to pick an interval between two of them; see F3")
        rows = keyed(self.val.access_records(None, when(a), when(b), buckets=[self.O]))
        keys = {k for k, _ in rows}
        for name, r in (("first", a), ("last", b)):
            if record_key(r) not in keys:
                raise Fail(f"asked for the interval from one record's time to another's, the answer lacks the {name} of the two")
        inside = [r for r in recs if when(a) <= when(r) <= when(b) and record_key(r) not in keys]
        if inside:
            raise Fail(f"{len(inside)} records with times inside the interval are not in the answer")
        out = [r for r in rows.values() if not (when(r) and when(a) <= when(r) <= when(b))]
        if out:
            raise Fail(f"{len(out)} records with times outside the interval came back")
        return f"{len(rows)} records"

    @probe("Q6", "Each way of asking, by store, by path and by identity, returns the records it should and no others.",
           "the engine asks by store and by path for the controlled stores and by identity for each developer, and joins "
           "the answers. A way of asking that misses records leaves reads out of the ledger. Asking by identity is the only "
           "way a developer's read outside the controlled stores is found.")
    def q_ways(self):
        mine = [(who, store, r) for who, store, r in self.mine() if when(r)]
        if not mine or self.t_last is None:
            raise NotTested("no access record of this run was found")
        mine = [(who, store, r) for who, store, r in mine if when(r) <= self.t_last]
        roots = {b: self.s.roots[b].rstrip("/") + "/" for b in (self.O, self.D)}
        ask = lambda login, **how: keyed(self.val.access_records(login, self.since, self.t_last, **how))
        got = ask(None, paths=[roots[self.O], roots[self.D]])
        lack = [r for _, _, r in mine if record_key(r) not in {k for k, _ in got}]
        if lack:
            raise Fail(f"asked by the paths of both stores, the answer lacks {len(lack)} of {len(mine)} records, among them "
                       f"{lack[0].get('rpc_type')} at {lack[0].get('path')}")
        got = ask(None, paths=[roots[self.D]])
        lack = [r for _, store, r in mine if store == self.D and record_key(r) not in {k for k, _ in got}]
        over = [r for r in got.values() if not str(r.get("path")).startswith(roots[self.D])]
        if lack or over:
            raise Fail(f"asked by the path of the table store, the answer lacks {len(lack)} of its records and holds {len(over)} from elsewhere")
        got = ask(self.dev.login)
        want = [(store, r) for who, store, r in mine if who is self.dev]
        lack = [r for _, r in want if record_key(r) not in {k for k, _ in got}]
        over = [r for r in got.values() if r.get("login_name") != self.dev.login]
        if lack or over:
            raise Fail(f"asked by the developer's identity, the answer lacks {len(lack)} of the developer's {len(want)} records"
                       + (f", among them {lack[0].get('rpc_type')} at {lack[0].get('path')}" if lack else "")
                       + f", and holds {len(over)} of other identities")
        return f"{len(mine)} records by path, {len(want)} by identity in {len({store for store, _ in want})} stores"

    @probe("Q7", "The answer does not depend on who asks: each identity's query shows every identity's records.",
           "the engine reads the access records through one adapter, in the demonstration the developer's, and needs every "
           "identity's records in the answer. Shown only its own, that adapter returns no opening by the inventory, and no "
           "development can be filed.")
    def q_who_asks(self):
        mine = self.mine()
        if not mine:
            raise NotTested("no access record of this run was found")
        for (login, store), (rows, _) in self.answers.items():
            keys = {k for k, _ in rows}
            lack = [(who, r) for who, st, r in mine if st == store and record_key(r) not in keys]
            if lack:
                by = sorted({who.login for who, _ in lack})
                raise Fail(f"the answer to {login} for {store} lacks {len(lack)} records that another identity's answer holds, "
                           f"made by {', '.join(by)}")
        return f"{len(self.answers)} answers, {len(mine)} records between them, none missing from any"

    @probe("Q8", "No call in the contract alters or removes an access record already written.",
           "the witness must be out of the roles' reach. If a write, a delete or a copy can change earlier records, a "
           "developer can edit the account of what was read.")
    def q_untouched(self):
        if self.closed is None:
            raise NotTested("the closed interval of Q3 could not be read")
        dev, own, O, D = self.dev, self.own, self.O, self.D
        for fn in (lambda: dev.put_object(O, self.key["a"], b"x\n3\n"), lambda: dev.delete_version(O, self.key["a"], self.V("w1")),
                   lambda: dev.delete_version(O, self.key["a"], self.V("w2")), lambda: dev.head_object(O, self.key["a"], self.V("w1")),
                   lambda: dev.list_keys(O, f"{self.P}/data/"), lambda: own.write_table(D, SCHEMA, self.table, self.t1),
                   lambda: own.snapshot(D, self.copy + "-b"), lambda: dev.read_table(D, SCHEMA, self.table, snapshot=self.copy),
                   lambda: dev.put_object(O, f"inventory/conformance-{self.s.tag}/by-the-developer.json", b"{}")):
            try:
                fn()
            except (Exception, SystemExit):
                pass
        time.sleep(self.s.margin_s)
        after = list(self.val.access_records(None, self.since, self.t_last, buckets=[O, D]))
        gone = whole(self.closed) - whole(after)
        if gone:
            r = json.loads(next(iter(gone)))
            raise Fail(f"after every writing call of the contract was made again, {sum(gone.values())} records returned before "
                       f"are gone or changed, among them {r.get('rpc_type')} at {r.get('path')}")
        return f"{len(self.closed)} records, unchanged"

    @probe("Q9", "The adapter has no public method beyond those the contract names (a check of names only).",
           "these probes say nothing about a method the contract does not name, and such a method may reach the store or "
           "the access records. Make it private, or take it out.")
    def q_names(self):
        extra = sorted({n for who in self.everyone for n in contract.outside_the_contract(who)})
        if extra:
            raise Fail("not in the contract: " + ", ".join(extra))

    # ------------------------------------------------------------------ S: the recording settings

    @probe("S1", "The recording settings read the same twice when nothing has changed, and can be written down as JSON.",
           "the engine fingerprints the settings in the start declaration and at every seal, and fails the ledger when a "
           "fingerprint differs. Settings that never read the same twice fail every validation.")
    def s_settings(self):
        a, b = self.step("settings-1").result, self.inv.audit_settings()
        if not isinstance(a, dict) or not isinstance(b, dict):
            raise Fail(f"the settings came back as {type(a).__name__}, not a dict")
        if json.dumps(a, sort_keys=True, default=str) != json.dumps(b, sort_keys=True, default=str):
            raise Fail("read at the start of the run and at the end, the settings differ")


def run(make, setup=None, out=print):
    """Run every probe against the adapters make(identity) returns. Prints one line for each through out
    (None for silence) and returns the lines as (id, verdict, what was asked, what a failure means, what was seen)."""
    r = Run(make, setup or Setup())
    r.act()
    r.fetch()
    r.match()
    results = []

    def say(pid, verdict, title, meaning, seen):
        results.append((pid, verdict, title, meaning, seen))
        if out:
            out(f"{verdict:<15}  {pid:<3}  {title}" + (f" If it fails: {meaning}" if meaning else "")
                + (f" Seen: {seen}" if seen and verdict != NOT_TESTED else "") + (f" Why not: {seen}" if verdict == NOT_TESTED else ""))

    for pid, title, meaning, name in PROBES:
        try:
            seen = getattr(r, name)()
            say(pid, PASS, title, meaning, seen)
        except NotTested as e:
            say(pid, NOT_TESTED, title, meaning, str(e))
        except Fail as e:
            say(pid, FAIL, title, meaning, str(e))
        except _NotDone as e:
            say(pid, FAIL, title, meaning, f"{e}, so this could not be asked")
        except (Exception, SystemExit) as e:
            say(pid, FAIL, title, meaning, f"the probe stopped on {type(e).__name__}: {str(e)[:160]}")
    for pid, title, why in NOT_TESTED_BY_ANY_PROBE:
        say(pid, NOT_TESTED, title, None, why)
    if out:
        n = collections.Counter(v for _, v, _, _, _ in results)
        out(f"{len(results)} lines: {n[PASS]} PASS, {n[FAIL]} FAIL, {n[NOT_TESTED]} NOT TESTED HERE")
    return results


def verdicts(results):
    return {pid: v for pid, v, _, _, _ in results}


def on_local_disk(cls=LocalStore, out=None, **setup):
    """The probes against a store class that lives in one folder, as the stand-in does, in a temporary folder."""
    root = tempfile.mkdtemp(prefix="conformance-")
    try:
        return run(lambda identity: cls(root, login=identity), Setup(**setup), out=out)
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ====================================================================== the self-test: stores broken on purpose
#
# Each class below is the stand-in with one defect, and names the probe that must fail on it. They are here
# to show that the probes can fail. None of them describes a real storage system.

class Bent(LocalStore):
    """The stand-in, with a hook: _bend(record) returns the records to write in place of the one the stand-in
    wrote, so a subclass can drop a record, change a field or add a record."""

    def _bend(self, row):
        return [row]

    def _log(self, *a, **k):
        at = os.path.getsize(self.log_path) if os.path.exists(self.log_path) else 0
        number = super()._log(*a, **k)
        with open(self.log_path, "r+") as f:
            f.seek(at)
            row = json.loads(f.read())
            f.seek(at)
            f.truncate()
            for r in self._bend(row):
                f.write(json.dumps(r) + "\n")
        return number


class NoPathsArgument(LocalStore):
    """the query for access records cannot be asked by path"""
    fails = ("C0",)

    def access_records(self, login, since, until, buckets=None):
        return super().access_records(login, since, until, buckets)


class RewritesUnrecorded(Bent):
    """a second write to a key leaves no access record"""
    fails = ("K1",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "PUT_OBJECT" and row["s3_version_id"] not in ("1", "-1") else [row]


class OldVersionReadsUnrecorded(Bent):
    """a read of a version that is no longer the newest leaves no access record"""
    fails = ("K2",)

    def _bend(self, row):
        if row["rpc_type"] != "GET_OBJECT":
            return [row]
        bucket, key = row["path"].split("/", 2)[1:]
        return [] if row["s3_version_id"] != self.latest_version(bucket, key) else [row]


class DescriptionReadsUnrecorded(Bent):
    """a read of an object's description leaves no access record"""
    fails = ("K3",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "HEAD_OBJECT" else [row]


class ListingsUnrecorded(Bent):
    """a listing of keys leaves no access record"""
    fails = ("K4",)

    def _bend(self, row):
        return [] if row["rpc_type"].startswith("LIST_OBJECTS") else [row]


class CopyQueriesUnrecorded(Bent):
    """a query of a point-in-time copy leaves no access record"""
    fails = ("K5",)
    asked = None

    def read_table(self, bucket, schema, table, snapshot=None):
        self.asked = snapshot
        return super().read_table(bucket, schema, table, snapshot)

    def _bend(self, row):
        return [] if row["rpc_type"] == "QUERY_DATA" and self.asked else [row]


class TableWritesUnrecorded(Bent):
    """a write of rows to a table leaves no access record"""
    fails = ("K6",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "INSERT_ROWS" else [row]


class TableCreationUnrecorded(Bent):
    """the creation of a table leaves no access record of its own"""
    fails = ("T4",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "CREATE_TABLE" else [row]


class DeleteAttemptsUnrecorded(Bent):
    """an attempt to remove a version leaves no access record"""
    fails = ("K7",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "DELETE_OBJECT" else [row]


class RefusalsUnrecorded(Bent):
    """a write that is refused leaves no access record"""
    fails = ("K8",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "PUT_OBJECT" and row["status"] != "Success" else [row]


class RefusalRecordedAsSuccess(Bent):
    """a write that is refused is recorded with status Success"""
    fails = ("K8",)

    def _bend(self, row):
        return [dict(row, status="Success")] if row["rpc_type"] == "PUT_OBJECT" else [row]


class FailedReadRecordedOddly(Bent):
    """a read that fails is recorded with a status the engine does not know as failed"""
    fails = ("K9",)

    def _bend(self, row):
        return [dict(row, status="InternalError")] if row["rpc_type"] == "GET_OBJECT" and row["status"] in FAILED_STATUSES else [row]


class FailedReadsUnrecorded(Bent):
    """a read that fails leaves no access record. That is allowed, and K9 then has no status to judge: it must
    say NOT TESTED HERE and must not pass"""
    untested = ("K9",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "GET_OBJECT" and row["status"] in FAILED_STATUSES else [row]


class ExtraOperationType(Bent):
    """every write of an object leaves a second record, of a type the engine does not classify"""
    fails = ("K10",)

    def _bend(self, row):
        return [row, dict(row, rpc_type="PUT_OBJECT_TAGGING", s3_request_id=uuid.uuid4().hex[:14])] if row["rpc_type"] == "PUT_OBJECT" else [row]


class OneIdentitysReadsUnrecorded(Bent):
    """reads of objects by one identity, the hold-out owner, leave no access record"""
    fails = ("K11",)

    def _bend(self, row):
        return [] if row["rpc_type"] == "GET_OBJECT" and row["login_name"] == "holdout-owner" else [row]


class MergesRepeatedReads(Bent):
    """a read repeated within a second by the same identity is folded into the record of the first"""
    fails = ("K12",)
    last = {}

    def _bend(self, row):
        if row["rpc_type"] != "GET_OBJECT":
            return [row]
        key, t = (self.root, row["login_name"], row["path"], row["s3_version_id"]), time.monotonic()
        again = t - self.last.get(key, -10) < 1
        self.last[key] = t
        return [] if again else [row]


class NamesAnotherIdentity(Bent):
    """records name each identity by an internal number, not by the login the adapter gives"""
    fails = ("F1",)

    def _bend(self, row):
        return [dict(row, login_name="uid-" + str(sum(row["login_name"].encode())))]


class ClockBehind(Bent):
    """the storage system's clock is thirty seconds behind the engine's"""
    fails = ("F2",)

    def _bend(self, row):
        return [dict(row, time=(dt.datetime.fromisoformat(row["time"]) - dt.timedelta(seconds=30)).isoformat())]


class TimesWithoutOffset(LocalStore):
    """record times carry no UTC offset"""
    fails = ("F2",)

    def access_records(self, login, since, until, buckets=None, paths=None):
        return [dict(r, time=re.sub(r"[+-]\d\d:\d\d$", "", r["time"])) for r in super().access_records(login, since, until, buckets, paths)]


class ObjectReadsStampedLate(Bent):
    """records of object reads carry a time two seconds later than the read"""
    fails = ("F3",)

    def _bend(self, row):
        if row["rpc_type"] != "GET_OBJECT":
            return [row]
        return [dict(row, time=(dt.datetime.fromisoformat(row["time"]) + dt.timedelta(seconds=2)).isoformat())]


class ReadPathCarriesVersion(Bent):
    """the record of an object read gives the path with the version tacked on"""
    fails = ("F4",)

    def _bend(self, row):
        return [dict(row, path=f"{row['path']}?versionId={row['s3_version_id']}")] if row["rpc_type"] == "GET_OBJECT" else [row]


class TableRecordsWithoutStoreName(Bent):
    """records of table operations carry no store name"""
    fails = ("F5",)

    def _bend(self, row):
        return [dict(row, s3_bucket_name=None)] if row["protocol"] == "NDB" else [row]


class WriteRecordsWithoutVersion(Bent):
    """the record of a write does not name the version written"""
    fails = ("F6",)

    def _bend(self, row):
        return [dict(row, s3_version_id="-1")] if row["rpc_type"] == "PUT_OBJECT" else [row]


class SuccessSpeltOtherwise(Bent):
    """a write that was done is recorded with status OK, not Success"""
    fails = ("F7",)

    def _bend(self, row):
        return [dict(row, status="OK")] if row["rpc_type"] == "PUT_OBJECT" and row["status"] == "Success" else [row]


class HandsBackAnotherNumber(LocalStore):
    """the request number handed back for a read is not the one in the access record"""
    fails = ("F8",)

    def get_object(self, bucket, key, version):
        return super().get_object(bucket, key, version)[0], uuid.uuid4().hex[:14]


class NumberKeptAsDecimal(Bent):
    """the access record keeps the request number as a whole number, not as the hex string handed back"""
    fails = ("F8",)

    def _bend(self, row):
        return [dict(row, s3_request_id=int(row["s3_request_id"], 16))]


class HandsBackHalfTheQuery(LocalStore):
    """a table query hands back the number of its first data call only"""
    fails = ("F9",)

    def read_table(self, bucket, schema, table, snapshot=None):
        data, numbers = super().read_table(bucket, schema, table, snapshot)
        return data, numbers.split(",")[0]


class OneTransactionForAll(Bent):
    """every table query carries the same transaction value"""
    fails = ("F9",)

    def _bend(self, row):
        return [dict(row, transaction_id="0")] if row["rpc_type"] == "QUERY_DATA" else [row]


class OverwritesInPlace(LocalStore):
    """a second write to a key replaces the version that was there"""
    fails = ("V1",)

    def put_object(self, bucket, key, data):
        version, number = super().put_object(bucket, key, data)
        if version not in (None, "1"):
            d = os.path.join(self.root, "objects", bucket, key)
            os.replace(os.path.join(d, version), os.path.join(d, str(int(version) - 1)))
            version = str(int(version) - 1)
        return version, number


class CountsOneVersion(LocalStore):
    """the count of versions never goes above one"""
    fails = ("V2",)

    def version_count(self, bucket, key):
        return min(1, super().version_count(bucket, key))


class DeletesOnRequest(LocalStore):
    """a version can be removed by whoever asks"""
    fails = ("V3",)

    def delete_version(self, bucket, key, version):
        os.remove(os.path.join(self.root, "objects", bucket, key, version))
        self._log("S3", "DELETE_OBJECT", "Success", f"/{bucket}/{key}", version)
        return "Deleted"


class SaysNothingOfRetention(LocalStore):
    """the store gives no date until which a version is held"""
    fails = ("V3",)

    def retained_until(self, bucket, key, version):
        return None


class LatestOfNothing(LocalStore):
    """a key that was never written is given a newest version all the same"""
    fails = ("V4",)

    def latest_version(self, bucket, key):
        try:
            return super().latest_version(bucket, key)
        except KeyError:
            return "1"


class ListsOnePage(LocalStore):
    """a listing returns the first ten keys and stops"""
    fails = ("V5",)

    def list_keys(self, bucket, prefix):
        return sorted(super().list_keys(bucket, prefix))[:10]


class AnyoneWritesAnywhere(LocalStore):
    """no write is refused"""
    fails = ("V6",)
    OWNERS = {}


class FailedReadMakesAFolder(LocalStore):
    """a read of a key that was never written makes a folder for it before it fails, as an earlier stand-in did"""
    fails = ("V7",)

    def get_object(self, bucket, key, version):
        os.makedirs(os.path.join(self.root, "objects", bucket, key), exist_ok=True)
        return super().get_object(bucket, key, version)


class QueryStopsAtThreeRows(LocalStore):
    """a table query returns the first three rows and stops"""
    fails = ("T1",)

    def read_table(self, bucket, schema, table, snapshot=None):
        data, numbers = super().read_table(bucket, schema, table, snapshot)
        return data.slice(0, 3), numbers


class CopyFollowsTheTable(LocalStore):
    """a point-in-time copy returns whatever the live table holds now"""
    fails = ("T2",)

    def read_table(self, bucket, schema, table, snapshot=None):
        return super().read_table(bucket, schema, table, None)


class CopyReadAtCopyPath(CopyQueriesUnrecorded):
    """a query of a point-in-time copy is recorded at the copy's location, not the table's"""
    fails = ("T3",)

    def _bend(self, row):
        if row["rpc_type"] != "QUERY_DATA" or not self.asked:
            return [row]
        bucket, rest = row["path"].split("/", 2)[1:]
        return [dict(row, path=f"/{bucket}/.copies/{self.asked}/{rest}")]


class ReturnsARecordTwice(LocalStore):
    """the last record of every answer comes back twice"""
    fails = ("Q1",)

    def access_records(self, login, since, until, buckets=None, paths=None):
        rows = super().access_records(login, since, until, buckets, paths)
        return rows + rows[-1:]


class CutsShortInSilence(LocalStore):
    """an answer never holds more than LIMIT records, and nothing says so"""
    fails = ("Q1", "Q2")
    LIMIT = 80

    def access_records(self, login, since, until, buckets=None, paths=None):
        return super().access_records(login, since, until, buckets, paths)[:self.LIMIT]


class CutsShortAndSaysSo(LocalStore):
    """an answer never holds more than LIMIT records, and the adapter says so when one was cut short. The
    records are still missing, so Q1 fails, but Q2 passes: the engine is told, and fails the ledger."""
    fails, passes = ("Q1",), ("Q2",)
    LIMIT = 80

    def access_records(self, login, since, until, buckets=None, paths=None):
        rows = super().access_records(login, since, until, buckets, paths)
        self.truncated = len(rows) > self.LIMIT
        return rows[:self.LIMIT]


class AnswersDiffer(LocalStore):
    """every second answer leaves out its last record"""
    fails = ("Q3",)
    asked = 0

    def access_records(self, login, since, until, buckets=None, paths=None):
        rows = super().access_records(login, since, until, buckets, paths)
        self.asked += 1
        return rows[:-1] if self.asked % 2 == 0 else rows


class TableRecordsArriveLate(LocalStore):
    """records of table operations reach the query LAG seconds after the others"""
    fails = ("Q4",)
    LAG = 0.15
    setup = {"later_s": 0.3}

    def access_records(self, login, since, until, buckets=None, paths=None):
        cut = now() - dt.timedelta(seconds=self.LAG)
        return [r for r in super().access_records(login, since, until, buckets, paths)
                if r["protocol"] != "NDB" or dt.datetime.fromisoformat(r["time"]) <= cut]


class LeavesOutTheLastInstant(LocalStore):
    """the query leaves out a record whose time is exactly the end of the interval"""
    fails = ("Q5",)

    def access_records(self, login, since, until, buckets=None, paths=None):
        return [r for r in super().access_records(login, since, until, buckets, paths) if dt.datetime.fromisoformat(r["time"]) < until]


class IdentityQueryMissesTables(LocalStore):
    """asked by identity alone, the query leaves out table operations"""
    fails = ("Q6",)

    def access_records(self, login, since, until, buckets=None, paths=None):
        rows = super().access_records(login, since, until, buckets, paths)
        return [r for r in rows if r["protocol"] != "NDB"] if login is not None and not buckets and not paths else rows


class EachSeesOnlyItsOwn(LocalStore):
    """each identity's query returns only that identity's own records"""
    fails = ("Q7",)

    def access_records(self, login, since, until, buckets=None, paths=None):
        return [r for r in super().access_records(login, since, until, buckets, paths) if r["login_name"] == self.login]


class DeleteForgets(LocalStore):
    """an attempt to remove a version, though refused, clears the earlier access records of that object"""
    fails = ("Q8",)

    def delete_version(self, bucket, key, version):
        rows = [l for l in open(self.log_path) if json.loads(l)["path"] != f"/{bucket}/{key}"]
        open(self.log_path, "w").writelines(rows)
        return super().delete_version(bucket, key, version)


class HasAForgetMethod(LocalStore):
    """the adapter has a public method the contract does not name"""
    fails = ("Q9",)

    def forget(self, before):
        return 0


class SettingsCarryTheTime(LocalStore):
    """the recording settings carry the time they were read"""
    fails = ("S1",)

    def audit_settings(self):
        return dict(super().audit_settings(), read_at=now().isoformat())


BROKEN = [c for c in list(vars().values()) if isinstance(c, type) and issubclass(c, LocalStore) and getattr(c, "fails", None)]
MENDED = [c for c in list(vars().values()) if isinstance(c, type) and issubclass(c, LocalStore) and getattr(c, "passes", None)]
SILENT = [c for c in list(vars().values()) if isinstance(c, type) and issubclass(c, LocalStore) and getattr(c, "untested", None)]
STORES = BROKEN + [c for c in MENDED + SILENT if c not in BROKEN]
# The self-test's settings; a store may add its own in `setup`. The burst is small to keep the self-test short.
# It must stay larger than the LIMIT of the two stores that cut answers short, and that LIMIT larger than the
# number of records a run makes in the object store before the burst.
QUICK = {"later_s": 0.0, "patience_s": 0.2, "burst": 100, "keys": 12}
# What the stand-in is known to fail, and why: nothing. A probe that finds a fault in the stand-in is entered here
# with its reason until the stand-in is mended. tests/test_conformance.py holds the stand-in to exactly this.
STAND_IN_FAILS = {}
_memo = {}


def self_test_results():
    """(the stand-in's verdicts, one line for each store). A line is (class, defect, probes that must fail,
    probes that must pass, probes that must be NOT TESTED HERE, verdicts, as it should be)."""
    if "r" not in _memo:
        base = verdicts(on_local_disk(LocalStore, **QUICK))
        lines = []
        for cls in STORES:
            v = verdicts(on_local_disk(cls, **{**QUICK, **getattr(cls, "setup", {})}))
            must_fail, must_pass, must_not = getattr(cls, "fails", ()), getattr(cls, "passes", ()), getattr(cls, "untested", ())
            ok = all(v[p] == FAIL for p in must_fail) and all(v[p] == PASS for p in must_pass) and all(v[p] == NOT_TESTED for p in must_not)
            lines.append((cls, " ".join(cls.__doc__.split(".")[0].split()), must_fail, must_pass, must_not, v, ok))
        _memo["r"] = (base, lines)
    return _memo["r"]


def uncovered():
    """Probes that no broken store fails. The stand-in itself counts for the probes it is known to fail."""
    tripped = {p for cls in BROKEN for p in cls.fails} | set(STAND_IN_FAILS)
    return [pid for pid, _, _, _ in PROBES if pid not in tripped]


def self_test(out=print):
    base, lines = self_test_results()
    good = True
    out(f"the stand-in as it is: fails {', '.join(sorted(p for p, v in base.items() if v == FAIL)) or 'nothing'}; "
        f"not tested: {', '.join(sorted(p for p, v in base.items() if v == NOT_TESTED and not p.startswith('N'))) or 'nothing'}")
    for cls, defect, must_fail, must_pass, must_not, v, ok in lines:
        good &= ok
        also = sorted(p for p in v if v[p] == FAIL and base[p] != FAIL and p not in must_fail)
        what = " and ".join(([f"{', '.join(must_fail)} must fail"] if must_fail else []) + ([f"{', '.join(must_pass)} must pass"] if must_pass else [])
                            + ([f"{', '.join(must_not)} must be not tested"] if must_not else []))
        got = ", ".join(f"{p} {v[p]}" for p in must_fail + must_pass + must_not)
        out(f"{'AS IT SHOULD BE' if ok else 'NOT SO':<15}  {cls.__name__}: {defect}. {what}; {got}."
            + (f" Also fails, beyond what the stand-in fails: {', '.join(also)}." if also else ""))
    left = uncovered()
    for pid in left:
        out(f"NO BROKEN STORE  {pid}: nothing here shows that this probe can fail")
    good &= not left
    n = len(lines)
    out(f"{n} stores, {sum(1 for l in lines if l[6])} as they should be; {len(PROBES)} probes, {len(PROBES) - len(left)} shown to fail on at least one store")
    return good


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(0 if self_test() else 1)
    print("The probes against the stand-in on local disk, in a temporary folder. The stand-in imitates a storage system;")
    print("nothing here shows what a real storage system does.\n")
    lines = on_local_disk(LocalStore, out=print)
    for pid, v, _, _, _ in lines:
        if v == FAIL and pid in STAND_IN_FAILS:
            print(f"\n{pid} is a fault of the stand-in, found by this probe and left as found: {STAND_IN_FAILS[pid]}")
    sys.exit(1 if any(v == FAIL for _, v, _, _, _ in lines) else 0)

"""Where the development data, the model record and the access records live.

LocalStore is an offline stand-in for tests: versioned objects, a lock that refuses deletes, table
snapshots and an access log, all on local disk. The builders' adapter for the storage system they tested on has
the same interface and is not in this repository; its access-record format is the one imitated here.

Tables are passed as pyarrow Tables. Every read returns the request ID the cluster gave it, so the
model record can name the exact reads made during model development.
"""
import collections, datetime as dt, io, json, os, time, uuid

import pyarrow as pa
import pyarrow.csv as pacsv


_WALL0, _MONO0 = dt.datetime.now(dt.timezone.utc), time.monotonic()


def now():
    """The time, taken once from the wall clock and advanced by the monotonic clock, so that a step of the
    host clock (seen on the workstation about every 31 s, eighth review N31) cannot reorder records or marks."""
    return _WALL0 + dt.timedelta(seconds=time.monotonic() - _MONO0)


class LocalStore:
    PROTECTED = ("inventory/", "access-evidence/")
    OWNERS = {"inventory/": "model-inventory", "access-evidence/": "model-inventory", "validation/": "independent-validator"}

    def __init__(self, root, login="trainer", inventory_login="model-inventory"):
        self.root, self.login, self.inventory_login = root, login, inventory_login
        os.makedirs(root, exist_ok=True)
        self.log_path = os.path.join(root, "access-log.jsonl")

    def _log(self, protocol, rpc, status, path, version="-1", tx=None):
        rid = uuid.uuid4().hex[:14]
        with open(self.log_path, "a") as f:
            f.write(json.dumps({"time": now().isoformat(), "login_name": self.login, "protocol": protocol,
                                "rpc_type": rpc, "status": status, "path": path, "s3_version_id": version,
                                "s3_bucket_name": path.split("/")[1],
                                "s3_request_id": rid, "transaction_id": tx or rid}) + "\n")
        return rid

    # objects, versioned and locked
    def _odir(self, bucket, key):
        d = os.path.join(self.root, "objects", bucket, key)
        os.makedirs(d, exist_ok=True)
        return d

    def put_object(self, bucket, key, data):
        owner = next((o for p, o in self.OWNERS.items() if key.startswith(p)), None)
        if owner and self.login != owner:
            return None, self._log("S3", "PUT_OBJECT", "AccessDenied", f"/{bucket}/{key}")
        d = self._odir(bucket, key)
        version = str(len(os.listdir(d)) + 1)
        with open(os.path.join(d, version), "wb") as f:
            f.write(data)
        return version, self._log("S3", "PUT_OBJECT", "Success", f"/{bucket}/{key}", version)

    def get_object(self, bucket, key, version):
        p = os.path.join(self.root, "objects", bucket, key, str(version))
        if not os.path.isfile(p):                # a read of what is not there changes nothing and is recorded as failed
            self._log("S3", "GET_OBJECT", "NoSuchKey", f"/{bucket}/{key}", version)
            raise FileNotFoundError(f"{bucket}/{key} version {version}")
        with open(p, "rb") as f:
            data = f.read()
        return data, self._log("S3", "GET_OBJECT", "Success", f"/{bucket}/{key}", version)

    def latest_version(self, bucket, key):
        d = os.path.join(self.root, "objects", bucket, key)
        if not os.path.isdir(d) or not os.listdir(d):
            raise KeyError(key)
        return str(len(os.listdir(d)))

    def version_count(self, bucket, key):
        self._log("S3", "LIST_OBJECT_VERSIONS", "Success", f"/{bucket}/{key}")
        d = os.path.join(self.root, "objects", bucket, key)
        return len(os.listdir(d)) if os.path.isdir(d) else 0

    def list_keys(self, bucket, prefix):
        self._log("S3", "LIST_OBJECTS_V2", "Success", f"/{bucket}/{prefix}")
        base = os.path.join(self.root, "objects", bucket)
        out = []
        for d, subdirs, files in os.walk(os.path.join(base, prefix)):
            if files and not subdirs:
                out.append(os.path.relpath(d, base))
        return out

    def delete_version(self, bucket, key, version):
        self._log("S3", "DELETE_OBJECT", "AccessDenied", f"/{bucket}/{key}", version)
        return "AccessDenied"

    # tables and snapshots
    def _tpath(self, bucket, schema, table, snapshot=None):
        base = os.path.join(self.root, "tables", bucket) if not snapshot else os.path.join(self.root, "snapshots", snapshot, bucket)
        return os.path.join(base, schema, table + ".csv")

    def head_object(self, bucket, key, version):
        """Object metadata only; leaves a HEAD_OBJECT record, as the storage system does."""
        self._log("S3", "HEAD_OBJECT", "Success", f"/{bucket}/{key}", version)

    def write_table(self, bucket, schema, table, data):
        p = self._tpath(bucket, schema, table)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if not os.path.exists(p):                # a table's creation is a record of its own, before its first rows
            self._log("NDB", "CREATE_TABLE", "Success", f"/{bucket}/{schema}/{table}")
        pacsv.write_csv(data, p)
        self._log("NDB", "INSERT_ROWS", "Success", f"/{bucket}/{schema}/{table}")

    def snapshot(self, bucket, name):
        import shutil
        shutil.copytree(os.path.join(self.root, "tables", bucket), os.path.join(self.root, "snapshots", name, bucket))

    def read_table(self, bucket, schema, table, snapshot=None):
        data = pacsv.read_csv(self._tpath(bucket, schema, table, snapshot))
        # the storage system tested records a point-in-time table read at the live table path, not the copy's
        tx = uuid.uuid4().hex[:8]
        r1 = self._log("NDB", "QUERY_DATA", "Success", f"/{bucket}/{schema}/{table}", tx=tx)   # two splits, one transaction,
        r2 = self._log("NDB", "QUERY_DATA", "Success", f"/{bucket}/{schema}/{table}", tx=tx)   # as 5.5.3 writes one row per call
        return data, f"{r1},{r2}"

    def access_records(self, login, since, until, buckets=None, paths=None):
        rows = [json.loads(l) for l in open(self.log_path)] if os.path.exists(self.log_path) else []
        return [r for r in rows if (login is None or r["login_name"] == login)
                and (not buckets or str(r["path"]).split("/")[1] in buckets)
                and (not paths or any(str(r["path"]).startswith(p) for p in paths))
                and since <= dt.datetime.fromisoformat(r["time"]) <= until]

    def retained_until(self, bucket, key, version):
        return now() + dt.timedelta(days=1)

    audit_config = {"protocols": ["S3", "DATABASE"], "max_retention_period": 168}
    store_audit = {}       # per-store audit settings, as a store-level policy would hold them

    def audit_settings(self):
        return dict(self.audit_config, stores=json.loads(json.dumps(self.store_audit)))


def csv_bytes(table):
    buf = io.BytesIO()
    pacsv.write_csv(table, buf)
    return buf.getvalue()


def from_csv(data):
    return pacsv.read_csv(io.BytesIO(data))

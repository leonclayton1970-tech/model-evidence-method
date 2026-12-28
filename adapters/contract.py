"""What the engine asks of a storage system: the contract a store adapter has to meet.

The engine never talks to a storage system. It talks to a store adapter, one object for each identity, and
every check it makes rests on what that adapter hands back. This file names every member the engine calls on
an adapter, found by reading the calls in engine/control.py and engine/model.py, and says for each one what
it takes, what it gives back and what it must guarantee for the engine's checks to mean anything.

It is written for someone who has a real storage system and wants to know whether it can serve as the
witness. Write a class with these members for your system (subclassing StoreAdapter is the easy way, and
Python then refuses to create an adapter with a method missing), then run the probes in conformance.py
against it. The stand-in on local disk, LocalStore in engine/store.py, is one such adapter. It does not
subclass StoreAdapter; shape_problems() below checks it member by member, and tests/test_conformance.py
runs that check and the probes against it. It has every member and no public method beyond them, and it
passes every probe. That says the stand-in is a fair imitation for these few hundred requests; it says
nothing about a real storage system.

Words. A store is a named container the engine passes as `bucket`: one holds objects (the development data,
the model records, the inventory, the ledger), another holds tables (the hold-outs). An identity is one
login. An access record is the storage system's own note of one request. The witness is the storage system
in its role of keeping those notes where no role can change them.

One adapter object is signed in as one identity. The engine is handed several: the inventory's, the
developer's, the validator's, the hold-out owner's. It also takes one adapter as its reader of access
records, and in the demonstration that reader is the developer's adapter, so the answer to a question about
access records must not depend on who asks.

What the contract cannot express is listed at the end of this docstring. Read it before trusting a pass.

The access record
-----------------
access_records() returns a list of dicts, one for each request the storage system handled. The engine reads
these fields and no others. RECORD_FIELDS below holds the same list for code to use.

time            When the storage system handled the request, by its own clock: a string in ISO 8601 form with
                a UTC offset, which datetime.fromisoformat can read. The engine orders everything by it and
                compares it with times that carry an offset, so a time without one cannot be used. The same
                record must carry the same string every time it is returned: the string is part of the key by
                which a sealed record is matched with a live one.
login_name      The identity that made the request, equal to the `login` of the adapter that made it.
rpc_type        The type of operation. The engine sorts every type into one of three sets and fails a
                development when the records of its period hold a type in none of them:
                  DATA_READS   a read of data: GET_OBJECT, QUERY_DATA, GET_DATA, FINISH_DATA
                  META_OPS     a read about data: LIST_SCHEMAS, LIST_TABLES, LIST_COLUMNS, GET_TABLE_STATS,
                               LIST_OBJECTS, LIST_OBJECT_VERSIONS, LIST_OBJECTS_V2, HEAD_BUCKET, and the two
                               in OBJECT_META, HEAD_OBJECT and GET_OBJECT_RETENTION
                  WRITE_OPS    a change: PUT_OBJECT, DELETE_OBJECT, INSERT_ROWS, CREATE_SCHEMA, CREATE_TABLE
                A type that begins LIST_OBJECT is a listing of keys. A type in OBJECT_META is a read of one
                object's description. The engine looks for PUT_OBJECT and CREATE_TABLE by name.
status          How the request ended. A write counts only when this is exactly "Success". A record of a type
                in DATA_READS counts as a read of data unless its status is in FAILED_STATUSES: AccessDenied,
                NoSuchKey, NoSuchVersion, NoSuchBucket, InvalidRange, Forbidden, NotFound. Any other status
                on such a record, a partial read or one the engine has never seen, counts as a read.
path            The exact location. For an object: the store's root, a slash, the key. For a table: the
                store's root, a slash, the schema, a slash, the table, and this is so for a query of a
                point-in-time copy as well as for one of the live table. The roots are stated in the start
                declaration, and in the demonstration the root of a store is a slash and its name. A named
                read matches only when the path is equal character for character.
s3_bucket_name  The name of the store, as the engine passes it in `bucket`. The engine matches on it together
                with the path. A record without it is still sealed (the engine also asks by path) but
                matches no named object or table.
s3_version_id   For a write or a read of an object, the version written or read. The engine reads a filed
                model record back by the version in the access record of its filing. Where the operation has
                no version the stand-in writes "-1". Compared after one change: a negative whole number other
                than -1 is read as an unsigned 64-bit number.
s3_request_id   The number the storage system gave the request, as a lowercase hex string: the same string
                the adapter handed to the caller. May be None or empty for a request that has none.
transaction_id  For a table query, one value shared by every record of that query and by no other query.
protocol        The route the request came by. Nothing is decided on it, but it is compared, as are status,
                s3_version_id, transaction_id and s3_bucket_name, when the sealed ledger is checked against
                the live records, so it must not change between two reads of one record.

A record may carry other fields. The whole record is sealed with json.dumps(record, sort_keys=True,
default=str), so its values must be plain JSON values or have a string form that never changes.

What the contract cannot express
--------------------------------
These are things the method needs of a storage system that no call below can show. The probes print each
of them as NOT TESTED HERE.

- Rights. The method needs each role to hold only its own rights and to be unable to lift a refusal. An
  adapter can show that one write was refused. It cannot show who may read what, who may write a hold-out
  table, or that an identity cannot grant itself more.
- The reach of the roles to the access records by another route. No call here takes an access record as
  its target, but a role may reach the place they are kept by some other means.
- Requests that do not go through the adapter: another protocol, another client, an administrator's
  console. The engine sees them only if the storage system records them and returns them to the same query.
- Retention over years, and against an administrator. retained_until() reports a date; nothing here waits
  for it.
- Whether a change to the recording settings shows in audit_settings(), and whether recording can be
  switched off and on again between two looks. The engine's heartbeat is its answer to the second.
- Whether the query returns records the caller does not already know about. A probe knows only its own
  requests.
"""
import abc
import inspect

DATA_READS = frozenset({"GET_OBJECT", "QUERY_DATA", "GET_DATA", "FINISH_DATA"})
OBJECT_META = frozenset({"HEAD_OBJECT", "GET_OBJECT_RETENTION"})
META_OPS = frozenset({"LIST_SCHEMAS", "LIST_TABLES", "LIST_COLUMNS", "GET_TABLE_STATS", "LIST_OBJECTS", "LIST_OBJECT_VERSIONS",
                      "LIST_OBJECTS_V2", "HEAD_BUCKET"}) | OBJECT_META
WRITE_OPS = frozenset({"PUT_OBJECT", "DELETE_OBJECT", "INSERT_ROWS", "CREATE_SCHEMA", "CREATE_TABLE"})
FAILED_STATUSES = frozenset({"AccessDenied", "NoSuchKey", "NoSuchVersion", "NoSuchBucket", "InvalidRange", "Forbidden", "NotFound"})
LISTING_PREFIX = "LIST_OBJECT"          # the engine treats every type that begins so as a listing of keys

RECORD_FIELDS = {
    "time": "ISO 8601 string with a UTC offset; the storage system's clock; the same string on every read of the record",
    "login_name": "the identity that made the request, equal to the adapter's login",
    "rpc_type": "one of DATA_READS, META_OPS or WRITE_OPS",
    "status": "'Success' for a write that was done; one of FAILED_STATUSES for a request that returned no data",
    "path": "store root + '/' + key for an object; store root + '/' + schema + '/' + table for a table or its copy",
    "s3_bucket_name": "the name of the store, as passed in `bucket`",
    "s3_version_id": "the version written or read; '-1' where there is none",
    "s3_request_id": "the request number as a lowercase hex string, the one handed to the caller; None or '' if none",
    "transaction_id": "one value for each table query, shared by all its records",
    "protocol": "the route the request came by; compared between sealed and live records, never decided on",
}


class StoreAdapter(abc.ABC):
    """One identity's way into the storage system. Every abstract method below is called by the engine or by
    the roles around it; the docstring of each says which.

    Three attributes go with the methods.

    login       The identity this adapter is signed in as, exactly as the access records name it in
                login_name. The engine writes it into the inventory's entries and compares it with the
                records. Set it before the adapter is used.
    truncated   Set by access_records() on every call. True means some part of the interval asked for
                could not be read whole. The engine reads it straight after each call and marks the ledger
                segment incomplete, which fails the ledger. Left False it is the adapter's word that the
                answer is whole. The stand-in never sets it.
    stats       Optional. A dict of numbers about the last call of access_records(), or None. The engine
                adds the numbers up across its calls (for a key named largest_answer it keeps the largest)
                and writes them into the ledger segment. Nothing is decided on them.
    """

    login = None
    truncated = False
    stats = None

    # ------------------------------------------------------------------ objects, versioned and held

    @abc.abstractmethod
    def put_object(self, bucket, key, data):
        """Write `data` (bytes) as a new version of object `key` in store `bucket`.

        Returns (version, request number). The version is a string that names these bytes for good. The
        engine keeps it in model records and inventory entries and passes it back to get_object(), so it
        must survive a round trip through JSON. The engine does not read the request number of a write.

        Guarantees.
        - A version once written never changes. A second write to the same key adds a version and leaves
          the first exactly as it was.
        - The write leaves one access record: rpc_type PUT_OBJECT, status "Success", the object's path,
          and in s3_version_id the version returned here. The engine takes the time a development was
          opened and the time its record was filed from these records, expects exactly one of each, and
          fetches the filed record by the version in the record.
        - When the identity may not write there, nothing is written. The stand-in returns (None, request
          number) and leaves a record with status "AccessDenied"; an adapter may raise instead. The engine
          never looks at what a refused write returns. It reads a successful write by the wrong identity
          from the access records and fails the development.

        Called by every role: the developer for data, code and the model record; the inventory for its
        entries and the ledger; the validator for outcomes and acceptances."""

    @abc.abstractmethod
    def get_object(self, bucket, key, version):
        """Read one version of an object. Returns (bytes, request number).

        `version` is a string as put_object() or latest_version() returned it, or as an access record
        gave it in s3_version_id after the one change described under that field.

        Guarantees.
        - The bytes are those written as that version, whatever has been written since.
        - The read leaves its own access record: a type in DATA_READS, a status not in FAILED_STATUSES,
          the object's path, the version read, and in s3_request_id the request number returned here as a
          lowercase hex string. This holds for a read repeated at once by the same identity too. The
          engine ends every ledger segment with a read of the start declaration, made moments after
          another read of it, and waits for the record that carries that read's number.
        - If the object or the version does not exist it raises an exception and returns nothing. If the
          storage system records the failed request, the status is one in FAILED_STATUSES. The stand-in
          records it as GET_OBJECT with status "NoSuchKey".
        - A read changes nothing: not the keys a listing returns, not a count of versions.

        Called by every role. The heartbeat is this call, once a second in every controlled store."""

    @abc.abstractmethod
    def latest_version(self, bucket, key):
        """The version string of the newest version of an object.

        Raises an exception when the key has never been written. The engine relies on that: it writes
        its heartbeat objects only when this call fails for them.

        The stand-in leaves no access record for this call. If your system records it, the type must be
        one the engine classifies, and for an identity other than the inventory or the validator a read
        of an object's description counts against a development unless a record names the object.

        Called by the inventory and the validator, to read control records by their newest version."""

    @abc.abstractmethod
    def version_count(self, bucket, key):
        """How many versions of an object exist, as a whole number, counting every write to the key.

        The engine takes a count of one to mean that an inventory entry, a ledger segment or a start
        declaration was written once and never replaced. A count that misses a rewrite lets a replaced
        entry pass as the original. The stand-in records the call as LIST_OBJECT_VERSIONS.

        Called by the validator, and by the inventory when it reads hold-out declarations."""

    @abc.abstractmethod
    def list_keys(self, bucket, prefix):
        """Every key in the store that begins with `prefix`, as a list of full keys (the same strings
        put_object() took), in any order. An empty list when there is none; it does not raise. The engine
        also passes a whole key as the prefix, to ask whether that one object exists.

        Guarantees.
        - Every key, however many there are. The engine finds openings, filings, sessions, dispositions,
          hold-out declarations, start declarations and ledger segments this way, and numbers new entries
          by counting what it finds.
        - The listing leaves an access record whose rpc_type begins LIST_OBJECT. Key names are user
          content: a listing by anyone but the inventory or the validator fails the development in whose
          period it falls. The one listing let through is of exactly a store's root, by an identity that
          queries a table in that store within two seconds.

        Called by the inventory and the validator."""

    @abc.abstractmethod
    def delete_version(self, bucket, key, version):
        """Try to remove one version of an object. Returns the outcome as a string.

        The engine calls this once in a validation, on a version of the development data, and only when
        retained_until() gave a time still to come. It expects the string "AccessDenied" exactly; any
        other answer fails the development. The version must still read back unchanged afterwards. The
        probes check that; the engine does not. The stand-in records the attempt as DELETE_OBJECT with
        status "AccessDenied".

        Called by the validator."""

    @abc.abstractmethod
    def retained_until(self, bucket, key, version):
        """Until when this version is held against removal: a datetime with a time zone, or None when
        nothing holds it.

        The engine compares the answer with its own clock. A time still to come makes it try a removal
        with delete_version(). None, or a time already past, makes it skip the attempt and say in the
        validation output that the hold has ended.

        Called by the validator."""

    # ------------------------------------------------------------------ tables and their copies

    @abc.abstractmethod
    def read_table(self, bucket, schema, table, snapshot=None):
        """Read every row of a table. `snapshot` names a point-in-time copy; None means the live table.
        The engine always passes `snapshot` by name.

        Returns (pyarrow.Table, request numbers). The second value is one string holding the request
        number of every data call the query made, as lowercase hex, with commas between them.

        Guarantees.
        - With a copy named, the rows are those the table held when the copy was taken, whatever has
          been written to the live table since.
        - Each data call leaves an access record: a type in DATA_READS (the stand-in writes QUERY_DATA),
          the table's own path even when a copy was read, the store's name, and its request number. The
          numbers returned are those of all the records of this query, no fewer: the model record names
          the hold-out query by them, and a data call it does not name fails the development.
        - Every record of one query carries the same transaction_id and no other query carries it. The
          engine takes one transaction to be one look at the hold-out.

        Called by the developer for the hold-out, by the validator for the copy and the live table, and
        by the hold-out owner to state the fingerprint of what it wrote."""

    # ------------------------------------------------------------------ the access records

    @abc.abstractmethod
    def access_records(self, login, since, until, buckets=None, paths=None):
        """Every access record with since <= time <= until, both ends included, as a list of dicts in the
        form set out at the top of this file. Any order; the engine sorts.

        `since` and `until` are datetimes with a time zone. The three ways of asking, as the engine uses
        them:
          login                  a string: only that identity's records, in every store. None: every identity.
          buckets=[names]        only records in those stores.
          paths=[prefixes]       only records whose path begins with one of the prefixes. The engine passes
                                 each store root with a slash after it.
        The engine asks by stores, by paths and by each developer's login and joins the answers, so that a
        record with no store name is still found by its path and a developer's read outside the controlled
        stores is found by the login. Each way of asking must return every record it describes.

        Guarantees.
        - Complete. Every record in the interval that fits the question, each once. A record left out is
          a read the ledger never seals. A record returned twice makes one opening look like two.
        - Honest about its limits. If any part of the interval could not be read whole, set
          self.truncated to True before returning; set it to False otherwise. An answer cut short in
          silence seals a ledger with reads missing.
        - Stable. The same question asked again gives the same records, field for field. The engine
          compares its sealed ledger with the live records both ways at every validation.
        - Settled. Once a wait the operator states has passed since a request (the engine's default is
          60 seconds, control.SETTLE_MARGIN_S), its record is in the answer. A record that arrives after
          a seal is missing from that segment: an honest development fails when the record of its
          hold-out query is late, and the sealed ledger stops matching the live records until a later
          seal takes the record in.
        - The same for every asker. Whichever identity's adapter asks, the answer holds every identity's
          records.
        - The clock. The engine finds its own marker read by asking for five seconds either side of its
          own clock, so the storage system's clock and the engine's must agree to within that.
        - Request numbers in the records are lowercase hex strings. If the storage system keeps them in
          another form the adapter converts them here, because only the adapter knows the form.
        - No call in this contract changes or removes a record that this call has once returned.

        Called through whichever adapter the engine was given as its reader of access records."""

    @abc.abstractmethod
    def audit_settings(self):
        """The storage system's settings for recording access, as a dict: which protocols are recorded,
        how long records are kept, and the settings of each controlled store.

        The engine fingerprints json.dumps(settings, sort_keys=True, default=str) in the start
        declaration and again at every seal, and fails the ledger when a fingerprint differs. So the dict
        must read the same every time nothing has changed, and must change when recording is switched off
        or narrowed, for the whole system or for one store.

        Called by the inventory."""

    # ------------------------------------------------------------------ not called by the engine

    @abc.abstractmethod
    def write_table(self, bucket, schema, table, data):
        """Write rows (a pyarrow.Table) to a table, creating the table if it does not exist.

        The engine itself never calls this. The hold-out owner does, in the demonstration, the tests and
        the attacks, and so do the probes. What the engine relies on is the trace it leaves: the table's
        creation as a CREATE_TABLE record, then each write as a record of a type in WRITE_OPS, all at the
        table's path with the store's name and the writer's identity. The engine requires the first write
        on record of a hold-out to be its creation by the owner, and every write to be by the owner and
        earlier than the hold-out's declaration.

        The stand-in replaces the table's rows on each call. Whether your system replaces or adds is
        yours to say; the probes accept either."""

    @abc.abstractmethod
    def snapshot(self, bucket, name):
        """Take a point-in-time copy, called `name`, of every table in the store, for read_table() to
        read later by that name.

        The engine itself never calls this; the hold-out owner does. On a real system the copy may be
        taken by other means, and the method here may then do nothing but refuse. The probes need it to
        work."""

    @abc.abstractmethod
    def head_object(self, bucket, key, version):
        """Read an object's description without its bytes.

        The engine itself never calls this. The tests, the attacks and the probes do, because the engine
        acts on the trace: a record of a type in OBJECT_META at the object's path. Such a read, by anyone
        but the inventory or the validator, of an object no record names fails the development in whose
        period it falls."""


# How the engine calls each method: the positional arguments it passes and the names it passes by keyword.
ENGINE_CALLS = {
    "put_object": [(3, ())],
    "get_object": [(3, ())],
    "latest_version": [(2, ())],
    "version_count": [(2, ())],
    "list_keys": [(2, ())],
    "delete_version": [(3, ())],
    "retained_until": [(3, ())],
    "read_table": [(3, ("snapshot",))],
    "access_records": [(3, ()), (3, ("buckets",)), (3, ("buckets", "paths"))],
    "audit_settings": [(0, ())],
}
# Called by the roles around the engine and by the probes, never by the engine.
OTHER_CALLS = {
    "write_table": [(4, ())],
    "snapshot": [(2, ())],
    "head_object": [(3, ())],
}
ATTRIBUTES = ("login", "truncated", "stats")       # truncated and stats may be absent; the engine then reads False and None
METHODS = tuple(ENGINE_CALLS) + tuple(OTHER_CALLS)


def shape_problems(adapter):
    """What is missing from an adapter before any probe is run: a list of plain sentences, empty when
    every method is there and can be called the way the engine calls it. It looks at names and arguments
    only. It says nothing about what the methods do."""
    out = []
    login = getattr(adapter, "login", None)
    if not isinstance(login, str) or not login:
        out.append("login is not set to the identity's name as a string")
    for name, calls in {**ENGINE_CALLS, **OTHER_CALLS}.items():
        fn = getattr(adapter, name, None)
        if not callable(fn):
            out.append(f"{name} is missing")
            continue
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            continue                                        # cannot be inspected; the probes will call it
        for positional, keywords in calls:
            try:
                sig.bind(*[None] * positional, **{k: None for k in keywords})
            except TypeError as e:
                by = f" and {', '.join(keywords)} by name" if keywords else ""
                out.append(f"{name} cannot be called with {positional} arguments{by} ({e})")
    return out


def outside_the_contract(adapter):
    """Public methods of an adapter that the contract does not name. The probes can say nothing about
    what such a method does to the store or to the access records."""
    return sorted(n for n in dir(adapter) if not n.startswith("_") and n not in METHODS
                  and callable(getattr(adapter, n, None)))

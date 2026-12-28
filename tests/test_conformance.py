"""The adapter contract and its probes (adapters/contract.py, adapters/conformance.py). The contract names what
the engine calls on a store and nothing else, the stand-in passes every probe, and each store broken on purpose
fails the probe it was built to fail. A probe that cannot fail is worthless."""
import os, re, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for d in (os.path.join(HERE, "..", "engine"), os.path.join(HERE, "..", "adapters"), HERE):
    sys.path.insert(0, d)
import control
import conformance
from conformance import FAIL, NOT_TESTED, PASS, PROBES, STAND_IN_FAILS, STORES, contract
from store import LocalStore

ENGINE = [os.path.join(os.path.dirname(os.path.abspath(control.__file__)), f) for f in ("control.py", "model.py")]
HANDLES = r"""(?<![\w."'])(?:self\.)?(?:store|inv|dev|val|acc|own)\."""      # the names the engine gives a store adapter


# ------------------------------------------------------------------ the contract against the engine's own code
def test_the_contract_holds_the_sets_the_engine_sorts_operations_into():
    for name in ("DATA_READS", "OBJECT_META", "META_OPS", "WRITE_OPS", "FAILED_STATUSES"):
        assert set(getattr(contract, name)) == set(getattr(control, name)), f"{name} in the contract is not the engine's"
    assert f'startswith("{contract.LISTING_PREFIX}")' in open(ENGINE[0], encoding="utf-8").read()


def test_the_engine_calls_what_the_contract_says_it_calls_and_nothing_else():
    """Read from the engine's source: every method called on a store adapter, and every attribute read."""
    text = "".join(open(p, encoding="utf-8").read() for p in ENGINE)
    called = set(re.findall(HANDLES + r"([a-z_]+)\(", text))
    assert called == set(contract.ENGINE_CALLS), (sorted(called - set(contract.ENGINE_CALLS)), sorted(set(contract.ENGINE_CALLS) - called))
    assert not called & set(contract.OTHER_CALLS)
    read = set(re.findall(HANDLES + r"([a-z_]+)\b(?!\()", text)) | set(re.findall(r'getattr\(acc, "(\w+)"', text))
    assert read - called == set(contract.ATTRIBUTES), sorted(read - called)


def test_the_engine_reads_no_field_of_an_access_record_that_the_contract_leaves_out():
    text = open(ENGINE[0], encoding="utf-8").read()
    fields = set(re.findall(r'\br\.get\("(\w+)"\)', text)) | set(re.findall(r'\br\["(\w+)"\]', text))
    fields |= set(re.findall(r'"(\w+)"', re.search(r"fields = \((.*?)\)", text).group(1)))      # compared between sealed and live
    assert fields - {"s3_request_id"} <= set(contract.RECORD_FIELDS) and fields >= set(contract.RECORD_FIELDS) - {"s3_request_id"}, \
        (sorted(fields - set(contract.RECORD_FIELDS)), sorted(set(contract.RECORD_FIELDS) - fields))
    assert 'r.get("s3_request_id")' in text


def test_the_stand_in_has_every_member_of_the_contract_and_no_method_beyond_it():
    store = LocalStore(tempfile.mkdtemp(), login="model-developer")
    assert contract.shape_problems(store) == []
    assert contract.outside_the_contract(store) == []


def test_a_store_with_a_member_missing_is_told_so():
    class Half:
        login = "someone"
        def get_object(self, bucket, key):                # one argument short of how the engine calls it
            pass
    problems = contract.shape_problems(Half())
    assert any(p.startswith("get_object cannot be called with 3 arguments") for p in problems), problems
    assert "put_object is missing" in problems and len(problems) == len(contract.METHODS)
    try:
        contract.StoreAdapter()
    except TypeError:
        pass
    else:
        raise AssertionError("an adapter with no methods was created")


def test_the_probes_tell_two_records_apart_as_the_engine_does():
    root = tempfile.mkdtemp()
    s = LocalStore(root, login="model-developer")
    t0 = conformance.now()
    v, _ = s.put_object("evid-dev", "a/b.csv", b"1")
    s.get_object("evid-dev", "a/b.csv", v), s.get_object("evid-dev", "a/b.csv", v), s.list_keys("evid-dev", "a/")
    rows = s.access_records(None, t0, conformance.now())
    assert len(rows) == 4 and [conformance.record_key(r) for r in rows] == [control.rowkey(r) for r in rows]
    assert list(conformance.keyed(rows + rows[:1])) == [k for k, _ in control.keyed(rows + rows[:1])]


# ------------------------------------------------------------------ the stand-in
def test_the_stand_in_passes_every_probe():
    """STAND_IN_FAILS is empty. A probe that finds a fault in the stand-in is entered there, with its reason, until
    the stand-in is mended; this test holds the stand-in to exactly that list."""
    base, _ = conformance.self_test_results()
    assert [pid for pid, _, _, _ in PROBES] == [p for p in base if not p.startswith("N")]
    failed = {p for p, v in base.items() if v == FAIL}
    assert failed == set(STAND_IN_FAILS) == set(), f"the stand-in fails {sorted(failed)}; it is known to fail {sorted(STAND_IN_FAILS)}"
    assert all(v == PASS for p, v in base.items() if not p.startswith("N")), sorted(p for p, v in base.items() if v != PASS)


def test_what_no_probe_can_show_is_said_and_not_passed():
    base, _ = conformance.self_test_results()
    assert [p for p in base if p.startswith("N")] == [pid for pid, _, _ in conformance.NOT_TESTED_BY_ANY_PROBE]
    assert all(base[p] == NOT_TESTED for p in base if p.startswith("N"))


def test_the_probes_at_their_full_size_give_the_same_verdicts_on_the_stand_in():
    base, _ = conformance.self_test_results()
    full = conformance.verdicts(conformance.on_local_disk(LocalStore, later_s=0.2))
    assert full == base, sorted(p for p in full if full[p] != base[p])


# ------------------------------------------------------------------ the stores broken on purpose
def test_every_probe_fails_on_at_least_one_store():
    assert conformance.uncovered() == []
    _, lines = conformance.self_test_results()
    tripped = {p for cls, _, _, _, _, v, _ in lines for p in getattr(cls, "fails", ()) if v[p] == FAIL} | set(STAND_IN_FAILS)
    assert tripped == {pid for pid, _, _, _ in PROBES}, sorted({pid for pid, _, _, _ in PROBES} - tripped)


def _the_store(cls):
    def test():
        base, lines = conformance.self_test_results()
        v = next(l[5] for l in lines if l[0] is cls)
        for p in getattr(cls, "fails", ()):
            assert base[p] != FAIL or p in STAND_IN_FAILS, f"{p} fails on the stand-in too, so this store shows nothing"
            assert v[p] == FAIL, f"{cls.__name__} ({cls.__doc__.split('.')[0]}) should fail {p} and got {v[p]}"
        for p in getattr(cls, "passes", ()):
            if not getattr(cls, "fails", ()):            # a store mended on purpose: the stand-in must not pass this already
                assert base[p] != PASS, f"{p} passes on the stand-in too, so this store shows nothing"
            assert v[p] == PASS, f"{cls.__name__} ({cls.__doc__.split('.')[0]}) should pass {p} and got {v[p]}"
        for p in getattr(cls, "untested", ()):           # the store cannot show the property: said, and not passed
            assert base[p] == PASS, f"{p} does not pass on the stand-in, so this store shows nothing"
            assert v[p] == NOT_TESTED, f"{cls.__name__} should leave {p} not tested and got {v[p]}"
    return test


for _cls in STORES:
    _what = "_".join([w + "_" + "_".join(getattr(_cls, w)) for w in ("fails", "passes", "untested") if getattr(_cls, w, ())])
    globals()[f"test_store_{_cls.__name__}_{_what}"] = _the_store(_cls)

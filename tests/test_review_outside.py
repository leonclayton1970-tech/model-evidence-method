"""The outside review of 28 Dec 2026 (made of the public repository by another AI model): each finding that was
fixed, as a test, and the one that is a limit of the method, stated as what happens."""
import itertools, json, os, subprocess, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import pyarrow as pa
import control, model
from control import inventory_file, inventory_open
from model import FEATURES, TARGET, develop
from config import CFG
from test_round5 import B, M, INV, DEV, VAL, world, check, failed

clean = lambda ok: all(ok[k] for k in ("replicated", "complete", "ledger"))
ZERO = {"intercept": 0.0, **{c: 0.0 for c in FEATURES}}


def people(outcomes, value=1.0):
    cols = {c: [value] * len(outcomes) for c in FEATURES}
    cols[TARGET] = list(outcomes); cols["applicant_id"] = list(range(1, len(outcomes) + 1))
    return pa.table(cols)


class filing:
    """The developer files a record changed in one place, in its one write."""
    def __init__(self, change):
        self.change = change
    def __getattr__(self, k):
        return getattr(json, k)
    def dumps(self, obj, **kw):
        if isinstance(obj, dict) and "parameter_estimates" in obj and "performance" in obj:
            self.change(obj); kw.pop("allow_nan", None)
        return json.dumps(obj, **kw)


def filed_with(change, months=None):
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    model.json = filing(change)
    try:
        develop(s[DEV], dict(CFG, version="1", rows_per_month=3000, **({"months": months} if months else {})))
    finally:
        model.json = json
    inventory_file(s[INV], s[DEV], B, M, "1")
    return check(s, "1")


# ------------------------------------------------------------------ the performance figure
def test_tied_scores_give_a_half_in_every_order():
    for order in set(itertools.permutations([0, 0, 1, 1])):
        assert model.performance(ZERO, people(order))["auc"] == 0.5, order


def test_one_outcome_class_has_no_performance_figure():
    assert model.performance(ZERO, people([0, 0, 0]))["auc"] is None
    assert model.performance(ZERO, people([1, 1]))["auc"] is None


def test_second_calculation_agrees_with_the_first_on_the_test_case():
    t = model.synthetic(3000, seed=5, start_id=10**6)
    coef = model.estimate(t)
    assert abs(control.pair_count_auc(model, coef, t) - model.performance(coef, t)["auc"]) <= 1e-6
    assert control.pair_count_auc(model, ZERO, people([0, 1, 1, 0])) == 0.5
    assert control.pair_count_auc(model, ZERO, people([1, 1])) is None


def test_a_wrong_holdout_figure_is_caught_by_the_second_calculation():
    """The outside review showed that the filed code and the reviewed implementation are one text, so a fault in
    it gives the same wrong figure on both sides. The second calculation is compared with the filed figure
    directly and shares no code with that text. Here the developer's copy files 1.0, as the old tie fault could."""
    keep = model.performance
    def wrong(coef, t):
        p = keep(coef, t)
        return dict(p, auc=1.0) if t.num_rows == 3000 else p              # the hold-out of the tests has 3,000 rows
    root, s = world()
    inventory_open(s[INV], B, M, "1", DEV)
    model.performance = wrong
    try:
        develop(s[DEV], dict(CFG, version="1", rows_per_month=2000))
    finally:
        model.performance = keep
    inventory_file(s[INV], s[DEV], B, M, "1")
    out, ok = check(s, "1")
    assert failed(out, "hold-out performance agrees with a second calculation"), out


# ------------------------------------------------------------------ the record
def test_a_filed_parameter_that_is_not_a_number_fails_in_every_position():
    for k in ["intercept"] + FEATURES:
        out, ok = filed_with(lambda r, k=k: r["parameter_estimates"].__setitem__(k, float("nan")))
        assert failed(out, "every filed and every re-estimated parameter is a finite number") and not clean(ok), (k, out)


def test_an_infinite_filed_parameter_fails():
    out, ok = filed_with(lambda r: r["parameter_estimates"].__setitem__(FEATURES[2], float("inf")))
    assert failed(out, "every filed and every re-estimated parameter is a finite number") and not clean(ok), out


def test_the_developer_cannot_file_a_value_that_is_not_a_number():
    try:
        json.dumps({"x": float("nan")}, allow_nan=False)
    except ValueError:
        pass
    else:
        raise AssertionError("allow_nan=False let a NaN through")
    assert "allow_nan=False" in open(model.__file__).read()


def test_a_changed_development_figure_fails():
    out, ok = filed_with(lambda r: r["performance"]["development"].__setitem__("auc", 0.999999))
    assert failed(out, "development performance replicated") and not clean(ok), out


def test_a_record_that_says_it_is_another_model_fails():
    out, ok = filed_with(lambda r: r.update(model_id="OTHER", version="9.9"))
    assert failed(out, "record names the model and version it was filed for") and not clean(ok), out


def test_an_honest_record_still_validates_clean():
    out, ok = filed_with(lambda r: None)
    assert clean(ok), out


# ------------------------------------------------------------------ request numbers
def test_request_numbers_are_compared_as_given_and_never_guessed():
    assert model.norm_rid("1234") == "1234"                               # hex 1234, not decimal 1234
    assert model.norm_rid("0x5B82") == "5b82" and model.norm_rid(" 5b82 ") == "5b82"
    assert model.norm_rid(None) == ""


# ------------------------------------------------------------------ the test runner
def test_the_runner_reports_a_failing_test():
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "engine")); os.makedirs(os.path.join(d, "tests"))
    import re
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_all.py")
    names = re.findall(r'"(test_\w+)"', open(here).read())                 # whatever the runner itself lists
    assert "test_offline" in names, names
    for n in names:
        open(os.path.join(d, "tests", n + ".py"), "w").write("def test_passes():\n    pass\n")
    assert subprocess.run([sys.executable, "-I", here, d], capture_output=True).returncode == 0
    open(os.path.join(d, "tests", "test_offline.py"), "w").write("def test_fails():\n    assert False\n")
    assert subprocess.run([sys.executable, "-I", here, d], capture_output=True).returncode == 1


# ------------------------------------------------------------------ a limit, not a fault that was fixed
def test_limit_a_development_on_one_month_alone_validates_clean():
    """Nothing in the method says which data a development should have read. It shows what was read."""
    out, ok = filed_with(lambda r: None, months=["2026-09"])
    assert clean(ok), out

"""Call every test_ function in the test files directly (pytest is not installed).   python tests/run_all.py [project dir]"""
import importlib.util, os, sys, time, traceback
root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(root, "engine")); sys.path.insert(0, os.path.join(root, "tests"))
tot = {}
for name in ("test_round5", "test_round9", "test_round10", "test_round11", "test_conformance", "test_review_outside", "test_offline"):
    spec = importlib.util.spec_from_file_location(name, os.path.join(root, "tests", name + ".py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    ok = bad = 0
    for k, fn in list(vars(m).items()):
        if k.startswith("test_") and callable(fn) and getattr(fn, "__module__", name) == name:
            t = time.time()
            try:
                fn(); ok += 1; print(f"ok   {name}.{k} ({time.time()-t:.1f}s)")
            except (Exception, SystemExit) as e:
                bad += 1; print(f"FAIL {name}.{k}: {type(e).__name__}: {str(e)[:300]}"); traceback.print_exc(limit=2)
    tot[name] = (ok, bad)
print(tot, "passed", sum(a for a, b in tot.values()), "failed", sum(b for a, b in tot.values()))
sys.exit(1 if any(b for a, b in tot.values()) else 0)

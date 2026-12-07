import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import audit


def test_detection_audit_is_complete_with_no_false_positives():
    out = audit.run(verbose=False)
    assert not out["missed"], out["missed"]
    assert not out["decoys"], out["decoys"]
    assert sum(v[1] for v in out["summary"].values()) >= 35

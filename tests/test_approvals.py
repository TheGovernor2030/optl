from optl import approvals


def record(**over):
    rec = {"plan_id": "x", "tool": "fs.write", "version": "0.2.0", "target": "a.txt", "action": "create", "new_sha256": "0" * 64, "old_sha256": None, "bytes": 1, "created_ts": "now", "expires_ts": "later", "expires_epoch": 9999999999, "approved_ts": None, "consumed_ts": None}
    rec.update(over)
    return rec


def test_round_trip(ws):
    rec = record()
    approvals.create("x", rec)
    assert approvals.load("x") == rec


def test_mark_approved(ws):
    approvals.create("x", record())
    approvals.mark_approved("x")
    assert approvals.load("x")["approved_ts"] is not None


def test_mark_consumed(ws):
    approvals.create("x", record())
    approvals.mark_consumed("x")
    assert approvals.load("x")["consumed_ts"] is not None


def test_mark_approved_rejects_consumed(ws):
    approvals.create("x", record(consumed_ts="done"))
    try:
        approvals.mark_approved("x")
    except ValueError:
        return
    raise AssertionError("expected ValueError")

from optl import backups


def test_backup_existing(ws):
    f = ws / "a.txt"
    f.write_text("hello\n")
    rel = backups.backup_existing("plan1", "a.txt", f)
    assert rel == ".audit/backups/plan1/a.txt"
    assert (ws / rel).read_text() == "hello\n"


def test_backup_missing_returns_none(ws):
    assert backups.backup_existing("plan1", "missing.txt", ws / "missing.txt") is None


def test_restore(ws):
    f = ws / "a.txt"
    f.write_text("orig\n")
    backups.backup_existing("plan1", "a.txt", f)
    f.write_text("changed\n")
    backups.restore("plan1", "a.txt", f)
    assert f.read_text() == "orig\n"

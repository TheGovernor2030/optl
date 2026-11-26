import sqlite3

import pytest

from optl import call


@pytest.fixture
def db(ws):
    p = ws / "t.db"
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
    conn.executemany("INSERT INTO t (name) VALUES (?)", [("a",), ("b",), ("c",), ("d",), ("e",)])
    conn.commit()
    conn.close()
    return "t.db"


def test_select(db):
    r = call("sqlite.query", {"db_path": db, "sql": "SELECT id, name FROM t ORDER BY id"})
    assert r["ok"]
    assert r["data"]["columns"] == ["id", "name"]
    assert r["data"]["row_count"] == 5
    assert r["data"]["rows"][0] == {"id": 1, "name": "a"}


def test_params(db):
    r = call("sqlite.query", {"db_path": db, "sql": "SELECT name FROM t WHERE id = ?", "params": [3]})
    assert r["ok"]
    assert r["data"]["rows"] == [{"name": "c"}]


def test_with_clause(db):
    r = call("sqlite.query", {"db_path": db, "sql": "WITH x AS (SELECT name FROM t WHERE id <= 2) SELECT * FROM x ORDER BY name"})
    assert r["ok"]
    assert [row["name"] for row in r["data"]["rows"]] == ["a", "b"]


@pytest.mark.parametrize("sql", ["INSERT INTO t (name) VALUES ('z')", "UPDATE t SET name = 'z'", "DELETE FROM t", "DROP TABLE t", "PRAGMA user_version", "SELECT 1; SELECT 2", "CREATE TABLE x (a INTEGER)", "ATTACH DATABASE 'other.db' AS o"])
def test_rejects_non_read_only(db, sql):
    r = call("sqlite.query", {"db_path": db, "sql": sql})
    assert not r["ok"]
    assert r["error"]["code"] == "SQL_NOT_READ_ONLY"


def test_missing_db(ws):
    r = call("sqlite.query", {"db_path": "nope.db", "sql": "SELECT 1"})
    assert not r["ok"]
    assert r["error"]["code"] == "DB_NOT_FOUND"


def test_db_path_escape(ws):
    r = call("sqlite.query", {"db_path": "../nope.db", "sql": "SELECT 1"})
    assert not r["ok"]
    assert r["error"]["code"] == "PATH_DENIED"


def test_row_cap_truncates(db):
    r = call("sqlite.query", {"db_path": db, "sql": "SELECT id FROM t ORDER BY id", "max_rows": 2})
    assert r["ok"]
    assert r["data"]["row_count"] == 2
    assert r["data"]["truncated"] is True


def test_sql_error(db):
    r = call("sqlite.query", {"db_path": db, "sql": "SELECT nope FROM t"})
    assert not r["ok"]
    assert r["error"]["code"] == "SQL_ERROR"

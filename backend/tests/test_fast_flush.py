"""tests/fast_flush.py의 쓰기 추적(A7): 쓴 표를 모으고, 못 읽은 문장이면 부정확 표시."""

from tests.fast_flush import _Tracker


def run(sqls: list[str]) -> _Tracker:
    tracker = _Tracker()
    for sql in sqls:
        tracker.wrapper(lambda *a: None, sql, (), False, {})
    return tracker


def test_reads_and_transaction_statements_write_nothing() -> None:
    tracker = run(
        ["SELECT 1", "SAVEPOINT `s1`", "RELEASE SAVEPOINT `s1`", "SET FOREIGN_KEY_CHECKS = 1"]
    )
    assert tracker.tables == set()
    assert tracker.exact


def test_writes_are_collected_by_table() -> None:
    tracker = run(
        [
            "INSERT INTO `oauth_client` (a) VALUES (1)",
            "INSERT IGNORE INTO `core_throttle` (a) VALUES (1)",
            "UPDATE `auth_user` SET a = 1",
            "DELETE FROM `accounts_member` WHERE id = 1",
        ]
    )
    assert tracker.tables == {"oauth_client", "core_throttle", "auth_user", "accounts_member"}
    assert tracker.exact


def test_ddl_or_unknown_statements_make_the_tracker_inexact() -> None:
    assert not run(["ALTER TABLE `oauth_client` DROP COLUMN x"]).exact
    assert not run(["TRUNCATE TABLE `oauth_client`"]).exact
    assert not run(["CREATE TABLE t (a int)"]).exact

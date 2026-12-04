"""`transaction=True` 시험의 teardown을 「쓴 표만 비우기」로 바꾼다(A7, #205).

Django는 시험마다 모든 표를 TRUNCATE한다. 이 저장소의 transaction 시험(test_concurrency,
test_sealed_secrets)은 모두 `serialized_rollback=True`라 시작 상태는 setup이 되돌려 넣는다.
시험 중 모든 연결의 `execute_wrapper`로 쓴 표(INSERT·UPDATE·DELETE·REPLACE)를 모아 끝에서
그 표만 DELETE한다. 스레드가 만든 연결도 `connection_created`로 같이 본다.
아래 어느 하나면 지금까지 하던 전체 flush로 돌아간다(상태는 늘 같다):
  - 해석 못 한 문장·DDL이 있었다
  - `serialized_rollback`이 아니거나 `available_apps`가 있다(post_migrate를 다시 돌려야 한다)
setup이 직렬화 상태를 되돌려 넣는 쓰기는 추적에서 뺀다. 쓴 표가 없으면 아무것도 안 한다.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from typing import Any

from django.db import connections
from django.db.backends.signals import connection_created
from django.test import TransactionTestCase

_READ = re.compile(
    r"^\s*\(*\s*(?:SELECT|SAVEPOINT|RELEASE|ROLLBACK|BEGIN|COMMIT|START|SET|SHOW|LOCK|UNLOCK|EXPLAIN)\b",
    re.I,
)
_WRITE = re.compile(
    r"^\s*(?:INSERT\s+(?:IGNORE\s+)?INTO|UPDATE(?:\s+IGNORE)?|DELETE\s+FROM|REPLACE\s+INTO)"
    r"\s+`?(\w+)`?(?=[\s(]|$)",
    re.I,
)

stats = {"fast": 0, "full": 0}


class _Tracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.tables: set[str] = set()
            self.exact = True

    def wrapper(
        self, execute: Callable[..., Any], sql: Any, params: Any, many: Any, context: Any
    ) -> Any:
        text = str(sql)
        if not _READ.match(text):
            match = _WRITE.match(text)
            with self._lock:
                if match:
                    self.tables.add(match.group(1))
                else:
                    self.exact = False
        return execute(sql, params, many, context)


tracker = _Tracker()
_installed = False


def _hook(connection: Any) -> None:
    if tracker.wrapper not in connection.execute_wrappers:
        connection.execute_wrappers.append(tracker.wrapper)


def install() -> None:
    global _installed
    if _installed:
        return
    _installed = True
    connection_created.connect(lambda sender, connection, **kw: _hook(connection), weak=False)

    target: Any = TransactionTestCase  # _fixture_*는 django-stubs에 없다
    original_setup = target.__dict__["_fixture_setup"].__func__
    original_teardown = target._fixture_teardown

    def setup(cls: Any) -> None:
        original_setup(cls)
        for conn in connections.all(initialized_only=True):
            _hook(conn)
        tracker.reset()  # setup이 직렬화 상태를 되돌려 넣은 쓰기는 센 것이 아니다

    def teardown(self: Any) -> None:
        names = list(self._databases_names(include_mirrors=False))
        conn = connections[names[0]] if names else None
        fast = (
            len(names) == 1
            and conn is not None
            and tracker.exact
            and self.available_apps is None
            and self.serialized_rollback
            and hasattr(conn, "_test_serialized_contents")
        )
        if not fast:
            stats["full"] += 1
            tracker.reset()
            original_teardown(self)
            return
        stats["fast"] += 1
        assert conn is not None
        tables = sorted(tracker.tables)
        tracker.reset()
        if not tables:
            return
        with conn.cursor() as cursor:
            cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
            try:
                for table in tables:
                    cursor.execute(f"DELETE FROM `{table}`")  # noqa: S608 — 표 이름은 우리 SQL에서 읽은 식별자
            finally:
                cursor.execute("SET FOREIGN_KEY_CHECKS = 1")

    target._fixture_setup = classmethod(setup)
    target._fixture_teardown = teardown

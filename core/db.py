"""Request-path database fail-fast helpers.

Centralises the Postgres "timeout trinity" that bounds how long a SINGLE request
can tie up a worker and a pooled DB connection:

    statement_timeout                    -> cap total run time of any one statement
    lock_timeout                         -> cap how long a statement WAITS for a lock
    idle_in_transaction_session_timeout  -> kill a transaction left open and idle

Why this matters for concurrency: a worker blocked on a slow query or a contended
row lock is a worker that can serve no one else, and -- behind PgBouncer in
TRANSACTION pooling mode -- it also pins one of the scarce (DEFAULT_POOL_SIZE)
server connections for the whole wait. Bounding these turns a slow/stuck query
into a fast, clean failure that frees the worker AND the connection for the next
request, instead of letting one bad query fan out into a site-wide pile-up.

NOTE on the music request path: the caps are on DB STATEMENTS only. A music GET
spends its time in an outbound Audius HTTP call (its own timeout), not in a DB
statement, and Django does not wrap the request in a transaction by default
(ATOMIC_REQUESTS is off), so statement_timeout never truncates an Audius call.

Two delivery mechanisms, same numbers:
  * OPTIONS (``request_timeout_options`` here, wired in settings) -- libpq startup
    options on the Django connection. Correct and immediate on a DIRECT Postgres
    connection (dev / test, or any non-pooled prod).
  * ALTER ROLE (``deploy/sql/00-request-timeouts.sql``) -- the DURABLE mechanism
    behind PgBouncer TRANSACTION mode: ``DISCARD ALL`` (the server reset query)
    resets session GUCs between pooled transactions, so startup OPTIONS do not
    survive -- per-role defaults do. Production MUST run that SQL to make the caps
    stick behind PgBouncer.

EXEMPT from the request-path cap:
  * maintenance management commands (migrate, loaddata, the weekly refresh, ...)
    -- a schema migration or bulk backfill legitimately runs longer than 8s and
    must never be killed mid-flight (``running_maintenance_command``);
  * the CELERY worker / beat processes -- background jobs are not the request
    path and must not inherit an 8s statement cap (``running_background_worker``).
If you ALSO apply the durable per-role SQL, run Celery as a role WITHOUT those
per-role caps (or keep its task batches short -- VDM00138_REFRESH_BATCH is tiny),
and use ``no_request_timeouts`` to lift the cap around any long maintenance write.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager

# Management commands that legitimately run long and must NOT inherit the tight
# request-path cap. A schema migration / bulk load / backfill / the weekly Audius
# refresh is allowed to take minutes; killing it at 8s would corrupt a deploy.
_MAINTENANCE_COMMANDS = frozenset({
    "migrate", "makemigrations", "sqlmigrate", "squashmigrations", "showmigrations",
    "flush", "loaddata", "dumpdata", "createsuperuser", "changepassword",
    "collectstatic", "dbshell", "shell", "shell_plus", "test", "check",
    "runserver",
    # Web-Apis2 project management commands that can run long / in bulk:
    "refresh_vdm00138_answers", "import_vdm00138_artists", "revoke_v2_install", "purge_redeem_challenges",
    "materialize_backend_secret_files", "rotate_backend_secret_keys", "verify_cfg_keys",
})


def running_maintenance_command() -> bool:
    """True when the current process is a long-running management command that
    must be exempt from the request-path statement/lock timeouts."""
    return len(sys.argv) > 1 and sys.argv[1] in _MAINTENANCE_COMMANDS


def running_background_worker() -> bool:
    """True when this process is a Celery worker / beat (or a Celery-spawned
    child). Background jobs are not the request path, so they must not inherit the
    tight request-path statement cap. Detected from argv[0] (the launched program)
    and an env flag children can carry."""
    prog = os.path.basename(sys.argv[0] or "").lower()
    if prog.startswith("celery"):
        return True
    if any(a == "celery" or a.endswith(("/celery", "\\celery")) for a in sys.argv[:2]):
        return True
    return os.environ.get("IS_CELERY", "").lower() in ("1", "true", "yes")


def request_timeouts_exempt() -> bool:
    """The request-path caps are applied only to the web (uvicorn) processes."""
    return running_maintenance_command() or running_background_worker()


def request_timeout_options(statement_ms: int, lock_ms: int, idle_tx_ms: int) -> str:
    """Build the libpq ``options`` string for the request-path timeouts.

    Each value is milliseconds; a value <= 0 omits that cap. Returns '' when all
    three are disabled, so the caller can skip touching OPTIONS entirely.
    """
    parts = []
    if statement_ms and statement_ms > 0:
        parts.append(f"-c statement_timeout={int(statement_ms)}")
    if lock_ms and lock_ms > 0:
        parts.append(f"-c lock_timeout={int(lock_ms)}")
    if idle_tx_ms and idle_tx_ms > 0:
        parts.append(f"-c idle_in_transaction_session_timeout={int(idle_tx_ms)}")
    return " ".join(parts)


def lift_request_timeouts() -> None:
    """Clear the request-path statement/lock timeouts for the CURRENT transaction.

    Call once at the top of an open ``transaction.atomic()`` around a legitimately
    long maintenance write so a large batch is never killed by the 8s/5s cap --
    even if the process happens to connect as the app role. ``SET LOCAL`` is
    transaction scoped (safe under PgBouncer transaction pooling) and auto-reverts
    at COMMIT/ROLLBACK. A no-op on non-Postgres backends (sqlite dev/test).
    """
    from django.db import connection

    if connection.vendor == "postgresql":
        with connection.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = 0")
            cur.execute("SET LOCAL lock_timeout = 0")


@contextmanager
def no_request_timeouts():
    """Context-manager form of :func:`lift_request_timeouts` for wrapping a long
    block explicitly (e.g. inside a data migration). Must be entered inside an
    open ``transaction.atomic()``."""
    lift_request_timeouts()
    yield

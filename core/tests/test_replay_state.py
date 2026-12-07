"""
Pruebas de H1 — ReplayStateStore (estado antirreplay persistente).

Contratos (aprobados para H1):
  - Paquete no autenticado: no modifica el estado.
  - Contador duplicado: rechazado.
  - Reinicio del receptor: conserva el estado.
  - Base ausente o corrupta: rechazo explícito.
  - Escritura fallida: no se admite.
  - Admisiones concurrentes: una sola aceptación.
  - Inicialización: distingue receptor nuevo de receptor que perdió su estado.
  - Ámbito: (transporte, node_id, signing_key_id, encryption_key_epoch).
"""

from __future__ import annotations

import multiprocessing
import sqlite3
import threading
from pathlib import Path

import pytest

from core.replay_state import (
    COUNTER_MAX,
    NO_ENCRYPTION_EPOCH,
    ReplayScope,
    ReplayStateCorrupt,
    ReplayStateIncompatible,
    ReplayStateMissing,
    ReplayStateStore,
    admit_vtrc,
    signing_key_id,
)
from crypto_layer.ed25519_sign import generate_keypair
from crypto_layer.vtrc_bundle import build_bundle

NODE = bytes.fromhex("0102030405060708")
SCOPE = ReplayScope("live", NODE, b"k" * 16, b"e" * 16)


def _db_bytes(path: Path) -> bytes:
    con = sqlite3.connect(str(path))
    dump = "\n".join(con.iterdump()).encode()
    con.close()
    return dump


@pytest.fixture
def store(tmp_path):
    s = ReplayStateStore.initialize(tmp_path / "replay.db", window_back=5, new_receiver=True)
    yield s
    s.close()


# ------------------------------------------------------------ admisión básica

class TestWindow:
    def test_duplicate_rejected(self, store):
        assert store.check_and_record(SCOPE, 7) is True
        assert store.check_and_record(SCOPE, 7) is False

    def test_out_of_order_within_window_accepted(self, store):
        assert store.check_and_record(SCOPE, 10) is True
        assert store.check_and_record(SCOPE, 6) is True
        assert store.check_and_record(SCOPE, 5) is True        # top - window_back
        assert store.check_and_record(SCOPE, 4) is False       # <= floor

    def test_forward_jump_accepted_and_bounded(self, store):
        for c in range(1, 30):
            store.check_and_record(SCOPE, c)
        assert store.check_and_record(SCOPE, 10**12) is True
        assert store.state(SCOPE) == (10**12, 10**12 - 6)
        rows = store._conn.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
        assert rows == 1

    @pytest.mark.parametrize("counter", [0, -1, COUNTER_MAX + 1, 2**64 - 1, True, 1.0])
    def test_out_of_range_rejected_without_exception(self, store, counter):
        assert store.check_and_record(SCOPE, counter) is False
        assert store.state(SCOPE) is None

    def test_counter_max_accepted(self, store):
        assert store.check_and_record(SCOPE, COUNTER_MAX) is True
        assert store.check_and_record(SCOPE, COUNTER_MAX) is False


class TestScopeIsolation:
    @pytest.mark.parametrize("other", [
        ReplayScope("broadcast", NODE, b"k" * 16, b"e" * 16),
        ReplayScope("live", b"\x09" * 8, b"k" * 16, b"e" * 16),
        ReplayScope("live", NODE, b"K" * 16, b"e" * 16),
        ReplayScope("live", NODE, b"k" * 16, b"E" * 16),
    ], ids=["transporte", "nodo", "llave-firma", "epoca-cifrado"])
    def test_scopes_do_not_share_state(self, store, other):
        assert store.check_and_record(SCOPE, 7) is True
        assert store.check_and_record(other, 7) is True

    def test_scope_state_survives_and_is_not_reset(self, tmp_path):
        path = tmp_path / "r.db"
        s = ReplayStateStore.initialize(path, window_back=5, new_receiver=True)
        s.check_and_record(SCOPE, 100)
        s.close()
        s = ReplayStateStore(path)
        assert s.state(SCOPE) == (100, 94)
        s.close()


# ------------------------------------------------------------ reinicio y apertura

class TestPersistence:
    def test_restart_keeps_state(self, tmp_path):
        path = tmp_path / "r.db"
        s = ReplayStateStore.initialize(path, window_back=5, new_receiver=True)
        assert s.check_and_record(SCOPE, 7) is True
        s.close()
        reopened = ReplayStateStore(path)
        assert reopened.check_and_record(SCOPE, 7) is False
        assert reopened.check_and_record(SCOPE, 8) is True
        reopened.close()

    def test_missing_db_rejected(self, tmp_path):
        with pytest.raises(ReplayStateMissing):
            ReplayStateStore(tmp_path / "nope.db")
        assert not (tmp_path / "nope.db").exists()

    def test_truncated_db_rejected(self, tmp_path):
        path = tmp_path / "r.db"
        ReplayStateStore.initialize(path, window_back=5, new_receiver=True).close()
        data = path.read_bytes()
        path.write_bytes(data[:100])
        for ext in ("-wal", "-shm"):
            Path(str(path) + ext).unlink(missing_ok=True)
        with pytest.raises(ReplayStateCorrupt):
            ReplayStateStore(path)

    def test_not_a_database_rejected(self, tmp_path):
        path = tmp_path / "r.db"
        path.write_bytes(b"not a database" * 100)
        with pytest.raises(ReplayStateCorrupt):
            ReplayStateStore(path)

    def test_foreign_sqlite_db_rejected(self, tmp_path):
        path = tmp_path / "r.db"
        con = sqlite3.connect(str(path))
        con.execute("CREATE TABLE x (y)")
        con.commit()
        con.close()
        with pytest.raises(ReplayStateCorrupt):
            ReplayStateStore(path)

    def test_schema_version_mismatch_rejected(self, tmp_path):
        path = tmp_path / "r.db"
        ReplayStateStore.initialize(path, window_back=5, new_receiver=True).close()
        con = sqlite3.connect(str(path))
        con.execute("UPDATE meta SET value = '999' WHERE key = 'schema_version'")
        con.commit()
        con.close()
        with pytest.raises(ReplayStateIncompatible):
            ReplayStateStore(path)

    def test_pragmas_effective(self, store):
        assert store._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert store._conn.execute("PRAGMA synchronous").fetchone()[0] == 2


class TestInitialization:
    def test_existing_db_not_overwritten(self, tmp_path):
        path = tmp_path / "r.db"
        s = ReplayStateStore.initialize(path, window_back=5, new_receiver=True)
        s.check_and_record(SCOPE, 50)
        s.close()
        with pytest.raises(FileExistsError):
            ReplayStateStore.initialize(path, window_back=5, new_receiver=True)
        s = ReplayStateStore(path)
        assert s.state(SCOPE) == (50, 44)
        s.close()

    def test_lost_state_requires_floors(self, tmp_path):
        with pytest.raises(ValueError, match="piso"):
            ReplayStateStore.initialize(tmp_path / "r.db", window_back=5, new_receiver=False)
        assert not (tmp_path / "r.db").exists()

    def test_new_receiver_rejects_floors(self, tmp_path):
        with pytest.raises(ValueError):
            ReplayStateStore.initialize(tmp_path / "r.db", window_back=5,
                                        new_receiver=True, floors={SCOPE: 10})

    def test_rebaseline_floor_blocks_old_counters(self, tmp_path):
        s = ReplayStateStore.initialize(tmp_path / "r.db", window_back=5,
                                        new_receiver=False, floors={SCOPE: 500})
        assert s.check_and_record(SCOPE, 500) is False
        assert s.check_and_record(SCOPE, 3) is False
        assert s.check_and_record(SCOPE, 501) is True
        assert s._conn.execute(
            "SELECT value FROM meta WHERE key = 'init_mode'").fetchone()[0] == "REBASELINE"
        s.close()


# ------------------------------------------------------------ escritura y concurrencia

class TestFailureAndConcurrency:
    def test_write_failure_not_admitted(self, store):
        store._conn.execute("CREATE TRIGGER fail BEFORE INSERT ON seen "
                            "BEGIN SELECT RAISE(ABORT, 'disco lleno simulado'); END")
        assert store.check_and_record(SCOPE, 7) is False
        assert store.state(SCOPE) is None
        store._conn.execute("DROP TRIGGER fail")
        assert store.check_and_record(SCOPE, 7) is True

    def test_threads_single_acceptance(self, store):
        results = []
        barrier = threading.Barrier(8)

        def worker():
            barrier.wait()
            results.append(store.check_and_record(SCOPE, 42))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results.count(True) == 1

    def test_processes_single_acceptance(self, tmp_path):
        path = tmp_path / "r.db"
        ReplayStateStore.initialize(path, window_back=5, new_receiver=True).close()
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(4) as pool:
            results = pool.map(_admit_in_process, [str(path)] * 4)
        assert results.count(True) == 1


def _admit_in_process(path: str) -> bool:
    s = ReplayStateStore(path)
    try:
        return s.check_and_record(SCOPE, 42)
    finally:
        s.close()


# ------------------------------------------------------------ .vtrc por difusión (G1)

class TestVtrcAdmission:
    @pytest.fixture
    def keys(self):
        return generate_keypair()

    def _raw(self, keys, counter):
        private_key, _ = keys
        return build_bundle(NODE, counter, b"payload", private_key, created_at_hint=1.0)

    def test_late_bundle_accepted_once(self, store, keys):
        _, public_key = keys
        assert admit_vtrc(self._raw(keys, 5), public_key, store) is not None
        assert admit_vtrc(self._raw(keys, 3), public_key, store) is not None
        assert admit_vtrc(self._raw(keys, 3), public_key, store) is None

    def test_bad_signature_does_not_touch_state(self, tmp_path, keys):
        path = tmp_path / "r.db"
        s = ReplayStateStore.initialize(path, window_back=5, new_receiver=True)
        before = _db_bytes(path)
        _, other_public = generate_keypair()
        assert admit_vtrc(self._raw(keys, 5), other_public, s) is None
        raw = bytearray(self._raw(keys, 5))
        raw[-1] ^= 0x01
        _, public_key = keys
        assert admit_vtrc(bytes(raw), public_key, s) is None
        assert _db_bytes(path) == before
        s.close()

    def test_vtrc_scope_uses_no_encryption_epoch(self, store, keys):
        _, public_key = keys
        admit_vtrc(self._raw(keys, 9), public_key, store)
        scope = ReplayScope("broadcast", NODE, signing_key_id(public_key), NO_ENCRYPTION_EPOCH)
        assert store.state(scope) == (9, 3)

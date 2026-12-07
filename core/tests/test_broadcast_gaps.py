"""
vtr-continuity — Brechas para difusión unidireccional (VTR-CONT-BCAST-000)
core/tests/test_broadcast_gaps.py

Cada prueba marcada con xfail(strict=True) describe el comportamiento que
necesita un receptor de difusión (carrusel por radio, sin canal de retorno)
y que el código actual todavía no cumple. Mientras la brecha exista, la
prueba aparece como XFAIL y el CI sigue en verde. Cuando una corrección la
cierre, la prueba pasará, strict=True la convertirá en fallo (XPASS) y
habrá que quitar la marca: así ninguna brecha se cierra sin que conste.

Las pruebas sin marca son controles: comportamiento que ya es correcto y
que las correcciones no deben romper.

Referencia: docs/VTR-CONT-BCAST-000.md

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import math
import secrets
from pathlib import Path

import pytest
import yaml

import core.dtn_fragmenter as dtn
from core.crypto_transport import ReplayWindow
from core.replay_state import NO_ENCRYPTION_EPOCH, ReplayScope, ReplayStateStore
from core.dtn_fragmenter import (
    DEFAULT_BUNDLE_TIMEOUT,
    FRAME_SIZE,
    MAX_BUNDLE_STORAGE,
    MAX_FRAGMENTS,
    PAYLOAD_MAX,
    BundleFragmenter,
    Fragment,
    FragmentStore,
)
from crypto_layer.vtrc_bundle import CounterVerificationStore

REPO_ROOT = Path(__file__).resolve().parents[2]
NODE = bytes.fromhex("0102030405060708")


def _real(fragments: list[Fragment]) -> list[Fragment]:
    return [f for f in fragments if not f.is_ghost]


@pytest.fixture
def counter_store(tmp_path):
    return CounterVerificationStore(db_path=tmp_path / "seen.db")


@pytest.fixture
def frag_store(tmp_path):
    return FragmentStore(db_path=tmp_path / "frags.db")


@pytest.fixture
def fragmenter():
    return BundleFragmenter(min_payload=PAYLOAD_MAX, max_payload=PAYLOAD_MAX)


@pytest.fixture
def default_fragmenter():
    # Configuración de producción: tamaño de fragmento aleatorio en [64, 216].
    return BundleFragmenter()


# ---------------------------------------------------------------- G1 / G2

class TestAntiReplay:
    def test_control_duplicate_counter_rejected(self, counter_store):
        assert counter_store.check_and_record(NODE, 5) is True
        assert counter_store.check_and_record(NODE, 5) is False

    def test_control_q02_still_rejects_late_counter(self, counter_store):
        # Q-02 (USB) está congelado y sigue siendo estrictamente creciente.
        # G1 se resuelve en el camino de difusión, no relajando Q-02.
        assert counter_store.check_and_record(NODE, 5) is True
        assert counter_store.check_and_record(NODE, 3) is False

    def test_late_unseen_counter_accepted(self, tmp_path):
        # G1, cerrada en H1: el camino de difusión usa ReplayStateStore.
        store = ReplayStateStore.initialize(tmp_path / "bcast.db", window_back=64,
                                            new_receiver=True)
        scope = ReplayScope("broadcast", NODE, b"k" * 16, NO_ENCRYPTION_EPOCH)
        assert store.check_and_record(scope, 5) is True
        # El bundle 3 se emitió antes pero llega después (carrusel, reordenamiento).
        assert store.check_and_record(scope, 3) is True
        assert store.check_and_record(scope, 3) is False
        store.close()

    def test_control_replay_rejected_in_same_process(self):
        window = ReplayWindow()
        assert window.check_and_record(NODE, 7) is True
        assert window.check_and_record(NODE, 7) is False

    def test_replay_rejected_after_receiver_restart(self, tmp_path):
        # G2, cerrada en H1: el estado persiste en ReplayStateStore.
        db = tmp_path / "live.db"
        scope = ReplayScope("live", NODE, b"k" * 16, b"e" * 16)
        before = ReplayStateStore.initialize(db, window_back=5, new_receiver=True)
        assert before.check_and_record(scope, 7) is True
        before.close()
        after_restart = ReplayStateStore(db)  # mismo receptor, proceso nuevo
        assert after_restart.check_and_record(scope, 7) is False
        after_restart.close()


# ---------------------------------------------------------------- G3

class TestForwardErrorCorrection:
    @pytest.mark.xfail(strict=True, reason=(
        "G3 en FragmentStore/BundleFragmenter: sin FEC. El camino de "
        "difusión ya no depende de esto: core/broadcast.py usa RaptorQ "
        "(RFC 6330); ver TestFec en core/tests/test_broadcast.py"))
    def test_bundle_completes_with_one_fragment_lost(self, fragmenter, frag_store):
        data = secrets.token_bytes(PAYLOAD_MAX * 8)
        real = _real(fragmenter.fragment(1, data))
        for frag in real[1:]:  # el fragmento 0 se perdió en el aire
            frag_store.store(frag)
        assert frag_store.is_complete(1)


# ---------------------------------------------------------------- G4

def _rf_config() -> dict:
    return yaml.safe_load((REPO_ROOT / "config" / "rf_config.yaml").read_text())


def _frag(bundle_id: int, index: int, total: int) -> Fragment:
    return Fragment(bundle_id=bundle_id, frag_index=index, total_frags=total,
                    payload_size=PAYLOAD_MAX, flags=0, data=bytes(PAYLOAD_MAX))


@pytest.fixture
def clock(monkeypatch):
    now = [dtn.time.time()]
    monkeypatch.setattr(dtn.time, "time", lambda: now[0])
    return now


@pytest.fixture
def lora_store(tmp_path):
    return FragmentStore.from_config(tmp_path / "lora.db", _rf_config(), "lora")


class TestPartialBundleRetention:
    def test_partial_bundle_survives_until_carousel_repeat(
            self, fragmenter, lora_store, clock):
        data = secrets.token_bytes(PAYLOAD_MAX * 4)
        real = _real(fragmenter.fragment(2, data))
        for frag in real[:-1]:
            lora_store.store(frag)
        # Una hora después, el carrusel vuelve a emitir el bundle completo.
        clock[0] += 3600.0
        lora_store.purge_timed_out()
        lora_store.store(real[-1])
        assert lora_store.is_complete(2)

    def test_partial_bundle_expires_after_retention(self, lora_store, clock):
        retention = _rf_config()["rf"]["lora"]["partial_bundles"]["retention_seconds"]
        lora_store.store(_frag(9, 0, 2))
        clock[0] += retention - 1
        assert lora_store.purge_timed_out() == 0
        clock[0] += 2
        assert lora_store.purge_timed_out() == 1
        assert lora_store.pending_bundles() == []

    def test_retention_counts_from_first_fragment(self, lora_store, clock):
        # Un emisor que gotea fragmentos no extiende la vida del parcial.
        retention = _rf_config()["rf"]["lora"]["partial_bundles"]["retention_seconds"]
        lora_store.store(_frag(9, 0, 3))
        clock[0] += retention - 10
        lora_store.store(_frag(9, 1, 3))
        clock[0] += 20
        lora_store.purge_timed_out()
        assert lora_store.pending_bundles() == []

    def test_retention_covers_max_bundle_at_duty_cycle(self):
        # Tiempo en aire LoRa (Semtech AN1200.13) con CR 4/5, preámbulo de 8
        # símbolos, cabecera explícita, CRC y sin LDRO. No incluye frames
        # fantasma, que también consumen ciclo de trabajo.
        lora = _rf_config()["rf"]["lora"]
        sf, bw = lora["spreading_factor"], lora["bandwidth_khz"] * 1000
        t_sym = (2 ** sf) / bw
        n_payload = 8 + max(math.ceil((8 * FRAME_SIZE - 4 * sf + 28 + 16) / (4 * sf)) * 5, 0)
        airtime = (8 + 4.25 + n_payload) * t_sym
        gap = airtime / (lora["duty_cycle_percent"] / 100)
        assert round(gap, 1) == 110.7                  # coincide con el comentario de DEFAULT_BUNDLE_TIMEOUT
        assert lora["partial_bundles"]["retention_seconds"] >= MAX_FRAGMENTS * gap

    def test_retention_within_dtn_ttl(self):
        cfg = _rf_config()
        assert cfg["rf"]["lora"]["partial_bundles"]["retention_seconds"] <= \
            cfg["dtn"]["max_ttl_seconds"]

    def test_storage_limit_holds_max_bundle(self):
        pb = _rf_config()["rf"]["lora"]["partial_bundles"]
        assert pb["max_bytes"] >= MAX_BUNDLE_STORAGE

    def test_max_bundles_evicts_oldest_partial(self, tmp_path, clock):
        store = FragmentStore(tmp_path / "s.db", bundle_timeout=3600.0, max_bundles=2)
        for bid in (1, 2, 3):
            store.store(_frag(bid, 0, 2))
            clock[0] += 1
        assert store.pending_bundles() == [2, 3]

    def test_new_fragment_of_existing_bundle_does_not_evict(self, tmp_path, clock):
        store = FragmentStore(tmp_path / "s.db", bundle_timeout=3600.0, max_bundles=2)
        store.store(_frag(1, 0, 2))
        clock[0] += 1
        store.store(_frag(2, 0, 2))
        clock[0] += 1
        store.store(_frag(1, 1, 2))
        assert store.pending_bundles() == [1, 2]
        assert store.is_complete(1)

    def test_max_bytes_evicts_oldest_but_never_own_bundle(self, tmp_path, clock):
        store = FragmentStore(tmp_path / "s.db", bundle_timeout=3600.0,
                              max_bytes=MAX_BUNDLE_STORAGE)
        store.store(_frag(1, 0, 2))
        clock[0] += 1
        for i in range(MAX_FRAGMENTS):
            assert store.store(_frag(2, i, MAX_FRAGMENTS))
        assert store.pending_bundles() == [2]
        assert store.is_complete(2)

    def test_config_without_policy_rejected(self, tmp_path):
        cfg = _rf_config()
        del cfg["rf"]["lora"]["partial_bundles"]
        with pytest.raises(ValueError, match="partial_bundles"):
            FragmentStore.from_config(tmp_path / "x.db", cfg, "lora")

    def test_config_retention_above_ttl_rejected(self, tmp_path):
        cfg = _rf_config()
        cfg["rf"]["lora"]["partial_bundles"]["retention_seconds"] = \
            cfg["dtn"]["max_ttl_seconds"] + 1
        with pytest.raises(ValueError, match="max_ttl_seconds"):
            FragmentStore.from_config(tmp_path / "x.db", cfg, "lora")

    @pytest.mark.parametrize("kwargs", [
        {"max_bundles": 0}, {"max_bundles": True},
        {"max_bytes": MAX_BUNDLE_STORAGE - 1},
    ])
    def test_invalid_limits_rejected(self, tmp_path, kwargs):
        with pytest.raises(ValueError):
            FragmentStore(tmp_path / "x.db", **kwargs)

    def test_control_default_timeout_value(self):
        assert DEFAULT_BUNDLE_TIMEOUT == 900.0

    def test_control_default_store_still_purges_at_900s(self, frag_store, clock):
        frag_store.store(_frag(4, 0, 2))
        clock[0] += DEFAULT_BUNDLE_TIMEOUT + 1
        assert frag_store.purge_timed_out() == 1


# ---------------------------------------------------------------- G5

class TestDeclaredSizeVsFragmenterCapacity:
    CAPACITY = MAX_FRAGMENTS * PAYLOAD_MAX          # 55 080 B

    @staticmethod
    def _declared_bytes() -> int:
        cfg = yaml.safe_load((REPO_ROOT / "config" / "rf_config.yaml").read_text())
        return cfg["dtn"]["max_bundle_size_kb"] * 1024

    def test_declared_dtn_limit_fits_fragmenter(self):
        assert self._declared_bytes() <= self.CAPACITY

    def test_declared_dtn_limit_is_largest_kb_that_fits(self):
        assert self._declared_bytes() + 1024 > self.CAPACITY

    def test_fragmenter_reports_capacity(self, default_fragmenter):
        assert default_fragmenter.max_bundle_size == self.CAPACITY

    def test_bundle_at_capacity_always_fragments(self, default_fragmenter):
        data = secrets.token_bytes(self.CAPACITY)
        for _ in range(20):                # el tamaño de cada fragmento es aleatorio
            frags = _real(default_fragmenter.fragment(5, data))
            assert len(frags) == MAX_FRAGMENTS
            assert default_fragmenter.reassemble(frags) == data

    def test_bundle_between_min_and_max_capacity_always_fragments(self, default_fragmenter):
        # Antes de P2.2, 255 x 64 < n <= 255 x 216 dependía del azar.
        data = secrets.token_bytes(40_000)
        for _ in range(20):
            assert default_fragmenter.reassemble(_real(default_fragmenter.fragment(6, data))) == data

    def test_declared_limit_always_fragments(self, default_fragmenter):
        data = secrets.token_bytes(self._declared_bytes())
        for _ in range(20):
            assert default_fragmenter.reassemble(_real(default_fragmenter.fragment(7, data))) == data

    def test_small_bundle_keeps_random_fragment_sizes(self, default_fragmenter, monkeypatch):
        monkeypatch.setattr(default_fragmenter, "_random_payload_size", lambda: dtn.MIN_PAYLOAD_SIZE)
        frags = _real(default_fragmenter.fragment(8, secrets.token_bytes(dtn.MIN_PAYLOAD_SIZE * 10)))
        assert [f.payload_size for f in frags] == [dtn.MIN_PAYLOAD_SIZE] * 10

    def test_control_fragmenter_rejects_oversized_bundle(self, default_fragmenter):
        with pytest.raises(ValueError, match="excede la capacidad"):
            default_fragmenter.fragment(3, secrets.token_bytes(self.CAPACITY + 1))


# ---------------------------------------------------------------- G7

class TestForgedFragment:
    @pytest.mark.xfail(strict=True, reason=(
        "G7 en FragmentStore: guarda fragmentos sin autenticar y el primero "
        "en llegar gana. El camino de difusión ya no depende de esto: "
        "BroadcastReceiver (H4) compara cada fragmento con el manifiesto "
        "firmado; ver core/tests/test_broadcast.py"))
    def test_forged_fragment_does_not_poison_bundle(self, fragmenter, frag_store):
        data = secrets.token_bytes(PAYLOAD_MAX * 3)
        real = _real(fragmenter.fragment(4, data))
        forged = Fragment(
            bundle_id=4, frag_index=0, total_frags=real[0].total_frags,
            payload_size=PAYLOAD_MAX, flags=0, data=bytes(PAYLOAD_MAX))
        frag_store.store(forged)          # llega primero, sin autenticar
        for _ in range(2):                # dos vueltas del carrusel
            for frag in real:
                frag_store.store(frag)
        rebuilt = fragmenter.reassemble(frag_store.retrieve(4))
        assert rebuilt == data

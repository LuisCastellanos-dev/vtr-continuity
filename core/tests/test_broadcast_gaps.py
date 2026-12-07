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

import secrets
from pathlib import Path

import pytest
import yaml

import core.dtn_fragmenter as dtn
from core.crypto_transport import ReplayWindow
from core.dtn_fragmenter import (
    DEFAULT_BUNDLE_TIMEOUT,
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

    @pytest.mark.xfail(strict=True, reason=(
        "G1: CounterVerificationStore rechaza todo counter <= máximo visto; "
        "un bundle legítimo que llega tarde o desordenado se pierde como si "
        "fuera replay"))
    def test_late_unseen_counter_accepted(self, counter_store):
        assert counter_store.check_and_record(NODE, 5) is True
        # El bundle 3 se emitió antes pero llega después (carrusel, reordenamiento).
        assert counter_store.check_and_record(NODE, 3) is True

    def test_control_replay_rejected_in_same_process(self):
        window = ReplayWindow()
        assert window.check_and_record(NODE, 7) is True
        assert window.check_and_record(NODE, 7) is False

    @pytest.mark.xfail(strict=True, reason=(
        "G2: ReplayWindow guarda en memoria lo ya visto; tras reiniciar el "
        "receptor acepta de nuevo un counter ya procesado"))
    def test_replay_rejected_after_receiver_restart(self):
        before = ReplayWindow()
        assert before.check_and_record(NODE, 7) is True
        after_restart = ReplayWindow()  # mismo receptor, proceso nuevo
        assert after_restart.check_and_record(NODE, 7) is False


# ---------------------------------------------------------------- G3

class TestForwardErrorCorrection:
    @pytest.mark.xfail(strict=True, reason=(
        "G3: sin FEC, perder un solo fragmento impide reconstruir el bundle "
        "hasta que el carrusel lo repita"))
    def test_bundle_completes_with_one_fragment_lost(self, fragmenter, frag_store):
        data = secrets.token_bytes(PAYLOAD_MAX * 8)
        real = _real(fragmenter.fragment(1, data))
        for frag in real[1:]:  # el fragmento 0 se perdió en el aire
            frag_store.store(frag)
        assert frag_store.is_complete(1)


# ---------------------------------------------------------------- G4

class TestPartialBundleRetention:
    @pytest.mark.xfail(strict=True, reason=(
        "G4: los bundles incompletos se purgan a los 900 s; un carrusel que "
        "repite cada hora nunca completa el bundle"))
    def test_partial_bundle_survives_until_carousel_repeat(
            self, fragmenter, frag_store, monkeypatch):
        data = secrets.token_bytes(PAYLOAD_MAX * 4)
        real = _real(fragmenter.fragment(2, data))
        start = dtn.time.time()
        for frag in real[:-1]:
            frag_store.store(frag)
        # Una hora después, el carrusel vuelve a emitir el bundle completo.
        monkeypatch.setattr(dtn.time, "time", lambda: start + 3600.0)
        frag_store.purge_timed_out()
        frag_store.store(real[-1])
        assert frag_store.is_complete(2)

    def test_control_default_timeout_value(self):
        assert DEFAULT_BUNDLE_TIMEOUT == 900.0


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
        "G7: los fragmentos no se autentican y el primero en llegar gana; un "
        "fragmento falso con el mismo índice bloquea al legítimo y envenena "
        "el bundle aunque el carrusel lo repita"))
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

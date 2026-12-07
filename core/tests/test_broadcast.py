"""
Pruebas de H4a — difusión con manifiesto firmado (core/broadcast.py).
"""

from __future__ import annotations

import random
import secrets

import pytest

from core.broadcast import (
    DEFAULT_REPAIR_RATIO,
    MANIFEST_ENTRY_SIZE,
    MANIFEST_REPAIR_RATIO,
    PACKET_SIZE,
    SYMBOL_SIZE,
    manifest_source_count,
    repair_count,
    MANIFEST_FLAG,
    MANIFEST_HEAD_SIZE,
    BroadcastReceiver,
    Manifest,
    build_broadcast,
)
from core.dtn_fragmenter import PAYLOAD_MAX, Fragment, GhostScheduler
from core.replay_state import ReplayStateStore
from crypto_layer.vtrc_v2 import OVERHEAD_SIZE, generate_hybrid_keypair

NODE = bytes.fromhex("0102030405060708")


@pytest.fixture(scope="module")
def keys():
    return generate_hybrid_keypair()


@pytest.fixture
def store(tmp_path):
    s = ReplayStateStore.initialize(tmp_path / "bcast.db", window_back=64, new_receiver=True)
    yield s
    s.close()


def _frames(frags):
    return [f.to_bytes() for f in frags]


def _run(receiver, frames):
    return [p for p in (receiver.ingest(f) for f in frames) if p is not None]


def _broadcast(keys, payload, counter=1, data_id=7):
    private, _ = keys
    return build_broadcast(payload, node_id=NODE, counter=counter, private_key=private,
                           data_bundle_id=data_id)


class TestDelivery:
    def test_one_cycle_delivers_once(self, keys, store):
        payload = secrets.token_bytes(4000)
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, _frames(_broadcast(keys, payload))) == [payload]

    def test_repeated_cycles_deliver_once(self, keys, store):
        payload = secrets.token_bytes(2000)
        frames = _frames(_broadcast(keys, payload))
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, frames * 3) == [payload]
        assert rx.stats["duplicate_object"] == 2

    def test_shuffled_with_data_before_manifest(self, keys, store):
        payload = secrets.token_bytes(3000)
        frames = _frames(_broadcast(keys, payload))
        random.Random(1).shuffle(frames)
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, frames) == [payload]

    def test_lost_fragment_completes_next_cycle_without_fec(self, keys, store):
        private, public = keys
        payload = secrets.token_bytes(3000)
        frags = build_broadcast(payload, node_id=NODE, counter=1, private_key=private,
                                data_bundle_id=7, repair_ratio=0)
        data = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        cycle1 = _frames([f for f in frags if f is not data[3]])
        rx = BroadcastReceiver(public, store)
        assert _run(rx, cycle1) == []
        assert _run(rx, _frames(frags)) == [payload]

    def test_restart_does_not_deliver_again(self, keys, tmp_path):
        payload = secrets.token_bytes(1000)
        frames = _frames(_broadcast(keys, payload))
        db = tmp_path / "r.db"
        ReplayStateStore.initialize(db, window_back=64, new_receiver=True).close()
        assert _run(BroadcastReceiver(keys[1], ReplayStateStore(db)), frames) == [payload]
        assert _run(BroadcastReceiver(keys[1], ReplayStateStore(db)), frames) == []

    def test_older_object_arriving_late_delivered(self, keys, store):
        new = secrets.token_bytes(500)
        old = secrets.token_bytes(500)
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, _frames(_broadcast(keys, new, counter=5, data_id=2))) == [new]
        assert _run(rx, _frames(_broadcast(keys, old, counter=3, data_id=1))) == [old]


class TestForgery:
    def test_g7_forged_data_fragment_does_not_poison(self, keys, store):
        payload = secrets.token_bytes(3000)
        frags = _broadcast(keys, payload)
        real = [f for f in frags if not f.is_ghost and not f.bundle_id & MANIFEST_FLAG]
        target = real[2]
        forged = Fragment(bundle_id=target.bundle_id, frag_index=target.frag_index,
                          total_frags=target.total_frags, payload_size=target.payload_size,
                          flags=0, data=secrets.token_bytes(PAYLOAD_MAX))
        manifest = [f for f in frags if f.bundle_id & MANIFEST_FLAG]
        data = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        # Manifiesto primero: el falso se compara con su hash y se descarta;
        # el real llega en la misma vuelta.
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, [forged.to_bytes()] + _frames(manifest + data)) == [payload]
        assert rx.stats["fragment_rejected"] == 1

    def test_g7_forged_fragment_before_manifest_recovered_by_fec(self, keys, store):
        payload = secrets.token_bytes(3000)
        frags = _broadcast(keys, payload)
        manifest = [f for f in frags if f.bundle_id & MANIFEST_FLAG]
        data = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        target = data[2]
        forged = Fragment(bundle_id=target.bundle_id, frag_index=target.frag_index,
                          total_frags=target.total_frags, payload_size=target.payload_size,
                          flags=0, data=secrets.token_bytes(PAYLOAD_MAX))
        rx = BroadcastReceiver(keys[1], store)
        # Datos antes que el manifiesto: el falso ocupa su índice en el búfer y
        # el real se ignora; al llegar el manifiesto el falso se descarta y los
        # paquetes de reparación cubren el índice perdido en la misma vuelta.
        assert _run(rx, [forged.to_bytes()] + _frames(data + manifest)) == [payload]
        assert rx.stats["fragment_rejected"] == 1

    def test_forged_manifest_fragment_never_delivers_forgery(self, keys, store):
        payload = secrets.token_bytes(1500)
        frags = _broadcast(keys, payload)
        m0 = next(f for f in frags if f.bundle_id & MANIFEST_FLAG)
        # PayloadID válido (bloque 0, ESI = índice) y símbolo falso.
        forged = Fragment(bundle_id=m0.bundle_id, frag_index=m0.frag_index,
                          total_frags=m0.total_frags, payload_size=m0.payload_size,
                          flags=0, data=m0.data[:4] + secrets.token_bytes(PAYLOAD_MAX - 4))
        rx = BroadcastReceiver(keys[1], store)
        # El paquete falso entra al decodificador del manifiesto, la firma no
        # verifica y el manifiesto se descarta; a lo sumo una vuelta más.
        delivered = _run(rx, [forged.to_bytes()] + _frames(frags))
        delivered += _run(rx, _frames(frags))
        assert delivered == [payload]
        assert rx.stats["manifest_rejected"] >= 1

    def test_other_key_never_delivers(self, keys, store):
        other = generate_hybrid_keypair()
        payload = secrets.token_bytes(800)
        frames = _frames(_broadcast(other, payload))
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, frames * 2) == []
        assert store._conn.execute("SELECT COUNT(*) FROM scopes").fetchone()[0] == 0

    def test_consistent_forgery_without_signature_never_delivers(self, keys, store):
        # Datos y manifiesto falsos coherentes entre sí, firmados con otra llave.
        other = generate_hybrid_keypair()
        fake = _broadcast(other, b"falso" * 100, data_id=7)
        real = _broadcast(keys, b"real" * 100, data_id=7)
        rx = BroadcastReceiver(keys[1], store)
        delivered = _run(rx, _frames(fake) + _frames(real) + _frames(real))
        assert delivered == [b"real" * 100]

    def test_manifest_packet_with_bad_payload_id_not_decoded(self, keys, store):
        payload = secrets.token_bytes(1500)
        frags = _broadcast(keys, payload)
        m0 = next(f for f in frags if f.bundle_id & MANIFEST_FLAG)
        bad = Fragment(bundle_id=m0.bundle_id, frag_index=m0.frag_index,
                       total_frags=m0.total_frags, payload_size=m0.payload_size,
                       flags=0, data=b"\xb9" + m0.data[1:])
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, [bad.to_bytes()] + _frames(frags)) == [payload]
        assert rx.stats["malformed"] == 1

    def test_malformed_and_ghost_frames_ignored(self, keys, store):
        rx = BroadcastReceiver(keys[1], store)
        assert rx.ingest(b"\x00" * 10) is None
        assert rx.stats["malformed"] == 1


class TestBoundsAndSizes:
    def test_unverified_buffer_is_bounded(self, keys, store):
        rx = BroadcastReceiver(keys[1], store, max_unverified_frames=10)
        for i in range(50):
            junk = Fragment(bundle_id=100 + i, frag_index=0, total_frags=2,
                            payload_size=PAYLOAD_MAX, flags=0,
                            data=secrets.token_bytes(PAYLOAD_MAX))
            rx.ingest(junk.to_bytes())
        assert rx._unverified_count() == 10
        assert rx.stats["buffer_full"] == 40

    def test_manifest_size(self, keys):
        payload = secrets.token_bytes(10_000)
        frags = _broadcast(keys, payload)
        k = -(-len(payload) // SYMBOL_SIZE)
        n = k + repair_count(k, DEFAULT_REPAIR_RATIO)
        signed = OVERHEAD_SIZE + MANIFEST_HEAD_SIZE + n * MANIFEST_ENTRY_SIZE \
            + len(b'{"type":"broadcast-manifest"}')
        km = -(-signed // SYMBOL_SIZE)
        manifest_frames = [f for f in frags if f.bundle_id & MANIFEST_FLAG]
        data_frames = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        assert len(data_frames) == n
        assert len(manifest_frames) == km + repair_count(km, MANIFEST_REPAIR_RATIO)
        assert manifest_source_count(len(manifest_frames)) == km

    def test_manifest_decode_rejects_inconsistent(self):
        m = Manifest(1, 10, bytes(32), (bytes(32),))
        assert Manifest.decode(m.encode()) == m
        with pytest.raises(ValueError):
            Manifest.decode(m.encode()[:-1])
        with pytest.raises(ValueError):
            Manifest.decode(Manifest(1, 500, bytes(32), (bytes(32),)).encode())   # k > n
        with pytest.raises(ValueError):
            Manifest.decode(Manifest(1, 0, bytes(32), (bytes(32),)).encode())
        with pytest.raises(ValueError):
            Manifest.decode(b"XXXX" + m.encode()[4:])
        with pytest.raises(ValueError):
            Manifest.decode(Manifest(MANIFEST_FLAG | 1, 10, bytes(32), (bytes(32),)).encode())

    def test_data_bundle_id_range(self, keys):
        with pytest.raises(ValueError):
            _broadcast(keys, b"x", data_id=MANIFEST_FLAG)


class TestFec:
    """G3: RaptorQ (RFC 6330) en datos y manifiesto."""

    @pytest.mark.parametrize("lose", ["source", "repair", "mixed"])
    def test_losses_up_to_repair_count_delivered_in_one_cycle(self, keys, store, lose):
        payload = secrets.token_bytes(4096)
        frags = _broadcast(keys, payload)
        data = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        k = -(-len(payload) // SYMBOL_SIZE)
        r = len(data) - k
        drop = {"source": data[:r], "repair": data[k:], "mixed": data[1:r:2] + data[k:k + r // 2]}[lose]
        cycle = _frames([f for f in frags if all(f is not d for d in drop)])
        assert _run(BroadcastReceiver(keys[1], store), cycle) == [payload]

    def test_manifest_losses_recovered(self, keys, store):
        payload = secrets.token_bytes(2000)
        frags = _broadcast(keys, payload)
        manifest = [f for f in frags if f.bundle_id & MANIFEST_FLAG]
        km = manifest_source_count(len(manifest))
        keep = manifest[len(manifest) - km:]          # solo k paquetes, casi todos de reparación
        data = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        assert _run(BroadcastReceiver(keys[1], store), _frames(keep + data)) == [payload]

    def test_too_many_losses_wait_for_next_cycle(self, keys, store):
        payload = secrets.token_bytes(4096)
        frags = _broadcast(keys, payload)
        data = [f for f in frags if not f.bundle_id & MANIFEST_FLAG]
        k = -(-len(payload) // SYMBOL_SIZE)
        drop = data[:len(data) - k + 2]
        rx = BroadcastReceiver(keys[1], store)
        assert _run(rx, _frames([f for f in frags if all(f is not d for d in drop)])) == []
        assert _run(rx, _frames(data)) == [payload]

    def test_all_fragments_full_size_and_ratio_zero(self, keys):
        private, _ = keys
        for ratio in (0, DEFAULT_REPAIR_RATIO):
            frags = build_broadcast(secrets.token_bytes(5000), node_id=NODE, counter=1,
                                    private_key=private, data_bundle_id=7, repair_ratio=ratio)
            assert {f.payload_size for f in frags} == {PACKET_SIZE}
        with pytest.raises(ValueError):
            build_broadcast(b"x", node_id=NODE, counter=1, private_key=private,
                            data_bundle_id=7, repair_ratio=-0.1)

    def test_random_manifest_packets_never_crash_decoder(self, keys, store):
        # Hallazgo de esta fase: un PayloadID con bloque fuente fuera de rango
        # hace entrar en pánico al decodificador de raptorq. Se validan antes.
        payload = secrets.token_bytes(1500)
        frags = _broadcast(keys, payload)
        m0 = next(f for f in frags if f.bundle_id & MANIFEST_FLAG)
        rx = BroadcastReceiver(keys[1], store)
        for i in range(300):
            data = secrets.token_bytes(PAYLOAD_MAX)
            if i % 2:                                   # PayloadID válido, símbolo basura
                data = b"\x00" + (i % m0.total_frags).to_bytes(3, "big") + data[4:]
            junk = Fragment(bundle_id=m0.bundle_id, frag_index=i % m0.total_frags,
                            total_frags=m0.total_frags, payload_size=PACKET_SIZE,
                            flags=0, data=data)
            rx.ingest(junk.to_bytes())
        rx._pending.clear()
        assert _run(rx, _frames(frags)) == [payload]

    def test_object_too_large_rejected(self, keys):
        with pytest.raises(ValueError, match="fragmentos"):
            _broadcast(keys, secrets.token_bytes(60_000))

    def test_ghosts_interleaved_and_ignored(self, keys, store):
        class Always:
            def should_inject(self):
                return True

            def make_ghost(self, bundle_id):
                return GhostScheduler().make_ghost(bundle_id)

        private, public = keys
        payload = secrets.token_bytes(1000)
        frags = build_broadcast(payload, node_id=NODE, counter=1, private_key=private,
                                data_bundle_id=7, ghosts=Always())
        assert sum(f.is_ghost for f in frags) == len(frags) // 2
        rx = BroadcastReceiver(public, store)
        assert _run(rx, _frames(frags)) == [payload]
        assert rx.stats["ghosts"] == len(frags) // 2

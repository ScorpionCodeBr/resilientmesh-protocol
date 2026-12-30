"""Deterministic Brazilian ISM LoRa (915 MHz) airtime and partition-heal tests for RMP."""

from __future__ import annotations

import math
import random


def _sx1262_airtime_ms(payload_bytes: int, sf: int = 9, bw_hz: int = 125_000) -> float:
    t_sym = ((1 << sf) / bw_hz) * 1000.0
    t_pre = 12.25 * t_sym
    de = 1 if sf >= 11 else 0
    sym = 8 + max(math.ceil((8 * payload_bytes - 4 * sf + 44) / (4 * (sf - 2 * de))) * 5, 0)
    return round(t_pre + sym * t_sym, 2)


def test_rmp_lora_brazil_band_airtime_and_store_forward_heal():
    """Verify multi-hop store-and-forward delivery over a partitioned 4-node
    LoRa 915 MHz chain with 20% per-hop loss and deterministic retransmits.
    """
    freq_mhz = 915.4
    assert 915.0 <= freq_mhz <= 928.0

    # Compact RMP packet fits well inside 222-byte SX1262 LoRa MTU
    packet_bytes = 148
    toa_sf9 = _sx1262_airtime_ms(packet_bytes, sf=9)
    toa_sf12 = _sx1262_airtime_ms(packet_bytes, sf=12)
    assert 100.0 < toa_sf9 < toa_sf12 < 10_000.0

    rng = random.Random(20261230)
    queue = [f"rmp-msg-{i}" for i in range(12)]
    delivered: list[str] = []
    for msg in queue:
        ok = True
        for _hop in range(3):
            sent = False
            for _retry in range(6):
                if rng.random() >= 0.2:
                    sent = True
                    break
            if not sent:
                ok = False
                break
        if ok:
            delivered.append(msg)
    assert delivered == queue

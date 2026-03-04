#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import os
import secrets
from datetime import datetime

from vpass import (
    ECUService,
    SEService,
    VPKIBaseline,
    Verifier,
    serialized_size_bytes,
    summary_stats_ms,
    wobj_raw_size_bytes,
)


def _now_ms() -> float:
    import time

    return time.perf_counter_ns() / 1_000_000.0


def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="V-PASS micro-benchmark evaluation script")
    p.add_argument("--trials", type=int, default=1000, help="number of benchmark trials")
    p.add_argument("--window-seconds", type=int, default=300, help="authorization window size")
    p.add_argument("--se-state-file", default=None, help="optional persisted SE state file path")
    p.add_argument(
        "--se-nvram-write-ms",
        type=float,
        default=0.0,
        help="extra delay to simulate SE NVRAM write latency per counter update",
    )
    p.add_argument("--bus-min-us", type=float, default=10.0, help="simulated IPC one-way min latency")
    p.add_argument("--bus-max-us", type=float, default=500.0, help="simulated IPC one-way max latency")
    p.add_argument(
        "--vpki-cert-bytes",
        type=int,
        default=200,
        help="baseline VPKI certificate bytes attached per packet",
    )
    p.add_argument(
        "--revocation-sizes",
        default="0,10000,100000",
        help="comma-separated blocklist sizes for lookup scalability benchmark",
    )
    p.add_argument(
        "--revocation-trials",
        type=int,
        default=3000,
        help="lookup iterations per blocklist size",
    )
    p.add_argument("--bbs-rounds", type=int, default=1800, help="proxy rounds for BBS+ prove")
    p.add_argument("--elgamal-rounds", type=int, default=900, help="proxy rounds for ElGamal encryption")
    p.add_argument("--nizk-rounds", type=int, default=1200, help="proxy rounds for NIZK bind")
    p.add_argument(
        "--ecu-backend",
        default="proxy",
        choices=["proxy", "pairing", "pairing-adapter"],
        help="ECU crypto backend",
    )
    p.add_argument(
        "--ecu-backend-module",
        default=None,
        help="optional python module for pairing adapter backend",
    )
    p.add_argument(
        "--strict-ecu-backend",
        action="store_true",
        help="fail fast if pairing adapter cannot be loaded",
    )
    p.add_argument(
        "--output-dir",
        default="results",
        help="directory to store csv output",
    )
    return p.parse_args()


def _sim_bus_latency_us(i: int, lo: float, hi: float) -> float:
    # Simulated IPC bus latency sweep for reproducible evaluation.
    if hi <= lo:
        return lo
    ratio = (i % 997) / 996.0
    return lo + (hi - lo) * ratio


def main() -> None:
    args = _args()
    os.makedirs(args.output_dir, exist_ok=True)

    se = SEService(
        window_seconds=args.window_seconds,
        state_file=args.se_state_file,
        simulate_nvram_write_ms=args.se_nvram_write_ms,
    )
    ecu = ECUService(
        backend_name=args.ecu_backend,
        backend_module=args.ecu_backend_module,
        strict_backend=args.strict_ecu_backend,
        bbs_rounds=args.bbs_rounds,
        elgamal_rounds=args.elgamal_rounds,
        nizk_rounds=args.nizk_rounds,
    )
    verifier = Verifier(se.attest_public_key_bytes())
    vpki = VPKIBaseline(certificate_size_bytes=args.vpki_cert_bytes)

    rows: list[dict[str, float]] = []
    for i in range(args.trials):
        ctx = f"ctx-safety-{i}"
        cred_public = f"cred-public-{i}".encode()
        h_int_ec = secrets.token_bytes(32)
        m_id_secret = secrets.token_bytes(32)

        bus_us = _sim_bus_latency_us(i, args.bus_min_us, args.bus_max_us)

        grant = se.derive_window_nym(ctx=ctx, h_int_ec=h_int_ec)
        ecu_result = ecu.build_wobj(grant=grant, m_id_secret=m_id_secret, cred_public=cred_public)

        payload = f"beacon-{i}".encode()
        packet = verifier.build_packet(se, grant, ecu_result.wobj, payload)
        ok, verify_timings = verifier.verify_packet(packet, blocklist=set())
        if not ok:
            raise RuntimeError("verifier rejected a valid packet")

        vpki_packet = vpki.build_packet(payload)
        vpki_ok, vpki_verify_timings = vpki.verify_packet(vpki_packet)
        if not vpki_ok:
            raise RuntimeError("vpki verifier rejected a valid packet")

        row = {
            "secure_time_read_ms": grant.timings_ms["secure_time_read_ms"],
            "counter_update_ms": grant.timings_ms["counter_update_ms"],
            "nvram_persist_ms": grant.timings_ms.get("nvram_persist_ms", 0.0),
            "prf_eval_ms": grant.timings_ms["prf_eval_ms"],
            "ase_sign_ms": grant.timings_ms["ase_sign_ms"],
            "sim_bus_latency_us": bus_us,
            "bbs_prove_ms": ecu_result.timings_ms["bbs_prove_ms"],
            "elgamal_enc_ms": ecu_result.timings_ms["elgamal_enc_ms"],
            "nizk_bind_ms": ecu_result.timings_ms["nizk_bind_ms"],
            "wobj_total_ms": ecu_result.timings_ms["wobj_total_ms"],
            "payload_sign_ms": packet.payload_sign_ms,
            "payload_verify_ms": verify_timings["payload_verify_ms"],
            "se_attestation_verify_ms": verify_timings["se_attestation_verify_ms"],
            "revocation_lookup_ms": verify_timings["revocation_lookup_ms"],
            "nizk_verify_proxy_ms": verify_timings["nizk_verify_proxy_ms"],
            "verifier_total_ms": verify_timings["verifier_total_ms"],
            "vpki_payload_sign_ms": vpki_packet.payload_sign_ms,
            "vpki_cert_verify_ms": vpki_verify_timings["vpki_cert_verify_ms"],
            "vpki_payload_verify_ms": vpki_verify_timings["vpki_payload_verify_ms"],
            "vpki_total_verify_ms": vpki_verify_timings["vpki_total_verify_ms"],
            "vpki_packet_overhead_bytes": float(vpki.per_packet_overhead_bytes(vpki_packet.payload_sig)),
            "wobj_size_bytes_json": float(serialized_size_bytes(ecu_result.wobj)),
            "wobj_size_bytes_raw": float(wobj_raw_size_bytes(ecu_result.wobj)),
        }
        rows.append(row)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    detail_path = os.path.join(args.output_dir, f"microbench_detail_{ts}.csv")
    summary_path = os.path.join(args.output_dir, f"microbench_summary_{ts}.csv")

    with open(detail_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    summary_rows = []
    for key in rows[0].keys():
        values = [float(r[key]) for r in rows]
        p99_idx = int(0.99 * (len(values) - 1))
        if "_us" in key:
            summary_rows.append({
                "metric": key,
                "mean": sum(values) / len(values),
                "p99": sorted(values)[p99_idx],
                "unit": "us",
            })
        elif "_bytes" in key:
            summary_rows.append({
                "metric": key,
                "mean": sum(values) / len(values),
                "p99": sorted(values)[p99_idx],
                "unit": "bytes",
            })
        else:
            stats = summary_stats_ms(values)
            summary_rows.append({
                "metric": key,
                "mean": stats["mean_ms"],
                "p99": stats["p99_ms"],
                "unit": "ms",
            })

    with open(summary_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["metric", "mean", "p99", "unit"])
        writer.writeheader()
        writer.writerows(summary_rows)

    # Evaluation of revocation list lookup scalability (Set-based lookup).
    revocation_sizes = [int(x.strip()) for x in args.revocation_sizes.split(",") if x.strip()]
    rev_rows = []
    for n in revocation_sizes:
        blocklist: set[str] = set()
        while len(blocklist) < n:
            blocklist.add(secrets.token_bytes(48).hex())
        lookup_values = []
        for _ in range(args.revocation_trials):
            tag = secrets.token_bytes(48).hex()
            t0 = _now_ms()
            _ = tag in blocklist
            lookup_values.append(_now_ms() - t0)
        stats = summary_stats_ms(lookup_values)
        rev_rows.append(
            {
                "blocklist_size": n,
                "lookup_mean_ms": stats["mean_ms"],
                "lookup_p99_ms": stats["p99_ms"],
            }
        )

    rev_path = os.path.join(args.output_dir, f"revocation_scale_{ts}.csv")
    with open(rev_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["blocklist_size", "lookup_mean_ms", "lookup_p99_ms"])
        writer.writeheader()
        writer.writerows(rev_rows)

    # Human-readable digest for quick copy into evaluation table.
    def _get(metric: str) -> tuple[float, float, str]:
        for x in summary_rows:
            if x["metric"] == metric:
                return float(x["mean"]), float(x["p99"]), str(x["unit"])
        raise KeyError(metric)

    print("=== V-PASS Microbench Complete ===")
    print(f"trials: {args.trials}")
    print(f"ecu_backend: {ecu.backend.name}")
    print(f"detail csv: {detail_path}")
    print(f"summary csv: {summary_path}")
    print(f"revocation scale csv: {rev_path}")

    key_metrics = [
        "secure_time_read_ms",
        "counter_update_ms",
        "nvram_persist_ms",
        "prf_eval_ms",
        "ase_sign_ms",
        "sim_bus_latency_us",
        "bbs_prove_ms",
        "elgamal_enc_ms",
        "nizk_bind_ms",
        "wobj_total_ms",
        "payload_sign_ms",
        "verifier_total_ms",
        "vpki_payload_sign_ms",
        "vpki_total_verify_ms",
        "vpki_packet_overhead_bytes",
        "wobj_size_bytes_raw",
        "wobj_size_bytes_json",
    ]
    for m in key_metrics:
        mean_v, p99_v, unit = _get(m)
        print(f"{m:24s} mean={mean_v:.4f} {unit}, p99={p99_v:.4f} {unit}")


if __name__ == "__main__":
    main()

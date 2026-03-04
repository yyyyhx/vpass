#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import os
import secrets
from datetime import datetime

from vpass import ECUService, SEService, VPKIBaseline, Verifier, summary_stats_ms, wobj_raw_size_bytes


def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="V-PASS two-loop end-to-end benchmark")
    p.add_argument("--messages", type=int, default=1000, help="messages sent in one window")
    p.add_argument("--window-seconds", type=int, default=300)
    p.add_argument("--context", default="ctx-safety")
    p.add_argument("--payload-bytes", type=int, default=200)
    p.add_argument("--se-state-file", default=None, help="optional persisted SE state file path")
    p.add_argument("--se-nvram-write-ms", type=float, default=0.0)
    p.add_argument("--vpki-cert-bytes", type=int, default=200)
    p.add_argument(
        "--ecu-backend",
        default="proxy",
        choices=["proxy", "pairing", "pairing-adapter"],
        help="ECU crypto backend",
    )
    p.add_argument("--ecu-backend-module", default=None)
    p.add_argument("--strict-ecu-backend", action="store_true")
    p.add_argument("--output-dir", default="results")
    return p.parse_args()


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
    )
    verifier = Verifier(se.attest_public_key_bytes())
    vpki = VPKIBaseline(certificate_size_bytes=args.vpki_cert_bytes)

    h_int_ec = secrets.token_bytes(32)
    cred_public = b"cred-public-e2e"
    m_id_secret = secrets.token_bytes(32)

    grant = se.derive_window_nym(ctx=args.context, h_int_ec=h_int_ec)
    ecu_result = ecu.build_wobj(grant=grant, m_id_secret=m_id_secret, cred_public=cred_public)
    setup_total_ms = grant.timings_ms["se_total_ms"] + ecu_result.timings_ms["wobj_total_ms"]
    wobj_size = wobj_raw_size_bytes(ecu_result.wobj)

    rows: list[dict[str, float | int]] = []
    vpass_message_ms: list[float] = []
    vpki_message_ms: list[float] = []
    vpass_tx_bytes_all: list[float] = []
    vpki_tx_bytes_all: list[float] = []

    for i in range(args.messages):
        payload = secrets.token_bytes(args.payload_bytes)

        packet = verifier.build_packet(se, grant, ecu_result.wobj, payload)
        ok, verify_timings = verifier.verify_packet(packet, blocklist=set())
        if not ok:
            raise RuntimeError("vpass verification failed")
        vpass_total = packet.payload_sign_ms + verify_timings["verifier_total_ms"]

        vpki_packet = vpki.build_packet(payload)
        vpki_ok, vpki_verify = vpki.verify_packet(vpki_packet)
        if not vpki_ok:
            raise RuntimeError("vpki verification failed")
        vpki_total = vpki_packet.payload_sign_ms + vpki_verify["vpki_total_verify_ms"]

        attach_wobj = 1 if i == 0 else 0
        # This script evaluates the two-loop communication protocol described in the paper:
        # 1. The initialization loop (Packet 0): Includes setup overhead (SE attestation + Window Object).
        # 2. The steady-state loop (Packets 1..N): Reuses the Window Object, resulting in significantly reduced overhead.
        vpass_tx_bytes = args.payload_bytes + len(packet.payload_sig) + (wobj_size if attach_wobj else 0)
        vpki_tx_bytes = args.payload_bytes + len(vpki_packet.payload_sig) + vpki.certificate_size_bytes

        row = {
            "msg_index": i,
            "vpass_setup_attached": attach_wobj,
            "vpass_payload_sign_ms": packet.payload_sign_ms,
            "vpass_verify_total_ms": verify_timings["verifier_total_ms"],
            "vpass_msg_total_ms": vpass_total,
            "vpass_msg_total_with_setup_ms": vpass_total + (setup_total_ms if attach_wobj else 0.0),
            "vpki_payload_sign_ms": vpki_packet.payload_sign_ms,
            "vpki_verify_total_ms": vpki_verify["vpki_total_verify_ms"],
            "vpki_msg_total_ms": vpki_total,
            "vpass_tx_bytes": float(vpass_tx_bytes),
            "vpki_tx_bytes": float(vpki_tx_bytes),
        }
        rows.append(row)
        vpass_message_ms.append(vpass_total)
        vpki_message_ms.append(vpki_total)
        vpass_tx_bytes_all.append(float(vpass_tx_bytes))
        vpki_tx_bytes_all.append(float(vpki_tx_bytes))

    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    detail_path = os.path.join(args.output_dir, f"e2e_detail_{ts}.csv")
    summary_path = os.path.join(args.output_dir, f"e2e_summary_{ts}.csv")

    with open(detail_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    steady_vpass = vpass_message_ms[1:] if len(vpass_message_ms) > 1 else vpass_message_ms
    steady_vpki = vpki_message_ms[1:] if len(vpki_message_ms) > 1 else vpki_message_ms
    steady_vpass_bytes = vpass_tx_bytes_all[1:] if len(vpass_tx_bytes_all) > 1 else vpass_tx_bytes_all
    steady_vpki_bytes = vpki_tx_bytes_all[1:] if len(vpki_tx_bytes_all) > 1 else vpki_tx_bytes_all

    s_vpass = summary_stats_ms(steady_vpass)
    s_vpki = summary_stats_ms(steady_vpki)
    avg_vpass_bytes = sum(vpass_tx_bytes_all) / len(vpass_tx_bytes_all)
    avg_vpki_bytes = sum(vpki_tx_bytes_all) / len(vpki_tx_bytes_all)
    steady_avg_vpass_bytes = sum(steady_vpass_bytes) / len(steady_vpass_bytes)
    steady_avg_vpki_bytes = sum(steady_vpki_bytes) / len(steady_vpki_bytes)
    savings_avg = (1.0 - avg_vpass_bytes / avg_vpki_bytes) * 100.0
    savings_steady = (1.0 - steady_avg_vpass_bytes / steady_avg_vpki_bytes) * 100.0

    summary_rows = [
        {"metric": "setup_total_ms", "value": setup_total_ms},
        {"metric": "wobj_size_raw_bytes", "value": float(wobj_size)},
        {"metric": "vpass_steady_msg_mean_ms", "value": s_vpass["mean_ms"]},
        {"metric": "vpass_steady_msg_p99_ms", "value": s_vpass["p99_ms"]},
        {"metric": "vpki_steady_msg_mean_ms", "value": s_vpki["mean_ms"]},
        {"metric": "vpki_steady_msg_p99_ms", "value": s_vpki["p99_ms"]},
        {"metric": "vpass_avg_tx_bytes_all_msgs", "value": avg_vpass_bytes},
        {"metric": "vpki_avg_tx_bytes_all_msgs", "value": avg_vpki_bytes},
        {"metric": "vpass_avg_tx_bytes_steady", "value": steady_avg_vpass_bytes},
        {"metric": "vpki_avg_tx_bytes_steady", "value": steady_avg_vpki_bytes},
        {"metric": "bandwidth_savings_percent_all_msgs", "value": savings_avg},
        {"metric": "bandwidth_savings_percent_steady", "value": savings_steady},
    ]

    with open(summary_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["metric", "value"])
        writer.writeheader()
        writer.writerows(summary_rows)

    print("=== V-PASS Two-Loop E2E ===")
    print(f"messages={args.messages}")
    print(f"ecu_backend={ecu.backend.name}")
    print(f"setup_total_ms={setup_total_ms:.4f}")
    print(f"wobj_size_raw_bytes={wobj_size}")
    print(f"vpass_steady_mean_ms={s_vpass['mean_ms']:.4f}, p99={s_vpass['p99_ms']:.4f}")
    print(f"vpki_steady_mean_ms={s_vpki['mean_ms']:.4f}, p99={s_vpki['p99_ms']:.4f}")
    print(f"bandwidth_savings_all_msgs={savings_avg:.3f}%")
    print(f"bandwidth_savings_steady={savings_steady:.3f}%")
    print(f"detail_csv={detail_path}")
    print(f"summary_csv={summary_path}")


if __name__ == "__main__":
    main()

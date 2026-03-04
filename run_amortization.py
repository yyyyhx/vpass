#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import os
import secrets
from datetime import datetime

from vpass import ECUService, SEService, serialized_size_bytes, wobj_raw_size_bytes


def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="V-PASS amortized communication analysis")
    p.add_argument("--k-list", default="1,2,5,10,20,50,100", help="comma-separated beacon counts")
    p.add_argument("--window-seconds", type=int, default=300)
    p.add_argument("--payload-sig-bytes", type=int, default=64)
    p.add_argument("--payload-bytes", type=int, default=200)
    p.add_argument("--vpki-cert-bytes", type=int, default=200)
    p.add_argument(
        "--size-mode",
        default="raw",
        choices=["raw", "json"],
        help="WObj size basis: raw cryptographic bytes or JSON payload bytes",
    )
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
    p.add_argument("--output-dir", default="results")
    return p.parse_args()


def main() -> None:
    args = _args()
    os.makedirs(args.output_dir, exist_ok=True)

    se = SEService(window_seconds=args.window_seconds)
    ecu = ECUService(
        backend_name=args.ecu_backend,
        backend_module=args.ecu_backend_module,
        strict_backend=args.strict_ecu_backend,
    )

    ctx = "ctx-safety-amortization"
    grant = se.derive_window_nym(ctx=ctx, h_int_ec=secrets.token_bytes(32))
    ecu_result = ecu.build_wobj(grant=grant, m_id_secret=secrets.token_bytes(32), cred_public=b"cred-public")
    wobj_size_raw = wobj_raw_size_bytes(ecu_result.wobj)
    wobj_size_json = serialized_size_bytes(ecu_result.wobj)
    wobj_size = wobj_size_raw if args.size_mode == "raw" else wobj_size_json

    rows = []
    k_list = [int(x.strip()) for x in args.k_list.split(",") if x.strip()]
    for k in k_list:
        vpass_auth_avg = (wobj_size + k * args.payload_sig_bytes) / k
        vpki_auth_avg = args.vpki_cert_bytes + args.payload_sig_bytes
        auth_savings = (1.0 - vpass_auth_avg / vpki_auth_avg) * 100.0
        vpass_total_avg = args.payload_bytes + vpass_auth_avg
        vpki_total_avg = args.payload_bytes + vpki_auth_avg
        total_savings = (1.0 - vpass_total_avg / vpki_total_avg) * 100.0
        rows.append(
            {
                "k": k,
                "wobj_size_bytes": wobj_size,
                "wobj_size_bytes_raw": wobj_size_raw,
                "wobj_size_bytes_json": wobj_size_json,
                "size_mode": args.size_mode,
                "payload_bytes": args.payload_bytes,
                "payload_sig_bytes": args.payload_sig_bytes,
                "vpki_cert_bytes": args.vpki_cert_bytes,
                "vpass_auth_avg_bytes_per_packet": round(vpass_auth_avg, 3),
                "vpki_auth_avg_bytes_per_packet": round(vpki_auth_avg, 3),
                "auth_savings_percent_vs_vpki": round(auth_savings, 3),
                "vpass_total_avg_bytes_per_packet": round(vpass_total_avg, 3),
                "vpki_total_avg_bytes_per_packet": round(vpki_total_avg, 3),
                "total_savings_percent_vs_vpki": round(total_savings, 3),
            }
        )

    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    out_path = os.path.join(args.output_dir, f"amortization_{ts}.csv")
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print("=== V-PASS Amortization ===")
    print(f"ecu_backend={ecu.backend.name}")
    print(f"size_mode={args.size_mode}")
    print(f"WObj size (used)={wobj_size} bytes")
    print(f"WObj size raw={wobj_size_raw} bytes, json={wobj_size_json} bytes")
    print(f"payload_bytes={args.payload_bytes}, payload_sig_bytes={args.payload_sig_bytes}, vpki_cert_bytes={args.vpki_cert_bytes}")
    print(f"output={out_path}")
    for r in rows:
        print(
            f"k={r['k']:>3d} -> auth(vpass={r['vpass_auth_avg_bytes_per_packet']:>8.3f} B, "
            f"vpki={r['vpki_auth_avg_bytes_per_packet']:>8.3f} B, "
            f"save={r['auth_savings_percent_vs_vpki']:>7.3f}%) | "
            f"total(vpass={r['vpass_total_avg_bytes_per_packet']:>8.3f} B, "
            f"vpki={r['vpki_total_avg_bytes_per_packet']:>8.3f} B, "
            f"save={r['total_savings_percent_vs_vpki']:>7.3f}%)"
        )


if __name__ == "__main__":
    main()

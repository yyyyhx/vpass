#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from vpass import RateLimitError, SEService


def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="V-PASS Sybil resistance demo")
    p.add_argument("--attempts", type=int, default=50, help="parallel pseudonym requests")
    p.add_argument("--window-seconds", type=int, default=300, help="authorization window size")
    p.add_argument("--context", default="ctx-safety", help="service context")
    p.add_argument("--output-dir", default="results", help="output directory")
    return p.parse_args()


def main() -> None:
    args = _args()
    os.makedirs(args.output_dir, exist_ok=True)

    se = SEService(window_seconds=args.window_seconds)
    now_ts = time.time()  # Keep all requests in the same window.

    def one_attempt(i: int) -> dict:
        h_int_ec = secrets.token_bytes(32)
        t0 = time.perf_counter_ns()
        try:
            grant = se.derive_window_nym(ctx=args.context, h_int_ec=h_int_ec, now_ts=now_ts)
            latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            return {
                "attempt": i,
                "status": "success",
                "window": grant.window_index,
                "latency_ms": latency_ms,
            }
        except RateLimitError as e:
            latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            return {
                "attempt": i,
                "status": "rejected",
                "error": str(e),
                "latency_ms": latency_ms,
            }

    results = []
    with ThreadPoolExecutor(max_workers=min(args.attempts, 32)) as ex:
        futures = [ex.submit(one_attempt, i) for i in range(args.attempts)]
        for f in as_completed(futures):
            results.append(f.result())

    results.sort(key=lambda x: x["attempt"])
    success = sum(1 for x in results if x["status"] == "success")
    rejected = sum(1 for x in results if x["status"] == "rejected")

    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    out_path = os.path.join(args.output_dir, f"sybil_demo_{ts}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "attempts": args.attempts,
                "context": args.context,
                "window_seconds": args.window_seconds,
                "success": success,
                "rejected": rejected,
                "results": results,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )

    print("=== V-PASS Sybil Demo ===")
    print(f"attempts={args.attempts}")
    print(f"success={success}")
    print(f"rejected={rejected}")
    print(f"details={out_path}")

    if success == 1 and rejected == args.attempts - 1:
        print("PASS: exactly one pseudonym granted per context per window")
    else:
        print("FAIL: unexpected result; inspect details JSON")


if __name__ == "__main__":
    main()

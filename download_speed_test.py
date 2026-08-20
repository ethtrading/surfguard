#!/usr/bin/env python3
"""Standalone download-speed test using only the Python standard library.

Downloads a small file over HTTP(S) with ``urllib.request``, times the
transfer, and reports the effective download speed in both MB/s and Mbps.
No third-party packages are required.

Default source is Cloudflare's on-demand test file:
    https://speed.cloudflare.com/__down?bytes=1000000   (1,000,000 bytes ~ 1 MB)

Usage examples:
    python3 download_speed_test.py                       # 1 MB, 3 runs, averaged
    python3 download_speed_test.py --size 10000000       # 10 MB
    python3 download_speed_test.py --url https://example.com/file.bin --runs 5
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
import urllib.request

DEFAULT_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
DEFAULT_SIZE = 1_000_000  # bytes (~1 MB)
DEFAULT_RUNS = 3
CHUNK_SIZE = 64 * 1024  # 64 KB read buffer
TIMEOUT_SECONDS = 30
MIN_USEFUL_BYTES = 500_000  # warn below this; tiny files give noisy results


def measure_download_speed(url: str, *, timeout: float = TIMEOUT_SECONDS) -> dict:
    """Download ``url`` once and return timing/speed statistics.

    Returns a dict with keys: bytes, elapsed_s, mb_per_s, mbps.
    Raises on network/HTTP errors so callers can handle or surface them.
    """
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "download-speed-test/1.0"},
    )

    start = time.perf_counter()
    total_bytes = 0
    with urllib.request.urlopen(request, timeout=timeout) as response:
        while True:
            chunk = response.read(CHUNK_SIZE)
            if not chunk:
                break
            total_bytes += len(chunk)

    elapsed = time.perf_counter() - start
    if elapsed <= 0:
        elapsed = 1e-9  # guard against a zero/negative timer edge case

    bytes_per_sec = total_bytes / elapsed
    return {
        "bytes": total_bytes,
        "elapsed_s": elapsed,
        "mb_per_s": bytes_per_sec / 1_000_000,  # MB/s (SI, 1e6 bytes)
        "mbps": (bytes_per_sec * 8) / 1_000_000,  # Mbps (SI, 1e6 bits)
    }


def cloudflare_url(size_bytes: int) -> str:
    """Build a Cloudflare on-demand test-file URL of the requested byte size."""
    return f"https://speed.cloudflare.com/__down?bytes={int(size_bytes)}"


def format_speed(results: list[dict]) -> str:
    """Pretty-print per-run and averaged results."""
    lines: list[str] = []
    for i, r in enumerate(results, 1):
        lines.append(
            f"  run {i}: {r['bytes']:,} bytes in {r['elapsed_s']:.2f}s  "
            f"-> {r['mb_per_s']:.2f} MB/s  ({r['mbps']:.2f} Mbps)"
        )

    if len(results) > 1:
        avg_mb = statistics.mean(r["mb_per_s"] for r in results)
        avg_mbps = statistics.mean(r["mbps"] for r in results)
        lines.append("")
        lines.append(f"  average: {avg_mb:.2f} MB/s  ({avg_mbps:.2f} Mbps)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download-speed test using only the standard library.",
    )
    parser.add_argument(
        "--url",
        help="Full URL of the file to download (defaults to Cloudflare's 1 MB test file).",
    )
    parser.add_argument(
        "--size",
        type=int,
        default=None,
        help="Byte size for Cloudflare's on-demand file; overrides --url (e.g. 10000000).",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=DEFAULT_RUNS,
        help=f"Number of downloads to average (default: {DEFAULT_RUNS}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=TIMEOUT_SECONDS,
        help=f"Per-request timeout in seconds (default: {TIMEOUT_SECONDS}).",
    )
    args = parser.parse_args(argv)

    url = cloudflare_url(args.size) if args.size else (args.url or DEFAULT_URL)

    print(f"Download speed test")
    print(f"  URL:      {url}")
    print(f"  Runs:     {args.runs}")
    print("")

    results: list[dict] = []
    for run in range(1, args.runs + 1):
        print(f"Run {run}/{args.runs} ...")
        try:
            result = measure_download_speed(url, timeout=args.timeout)
        except Exception as exc:  # network errors, HTTP errors, timeouts, etc.
            print(f"  failed: {exc}")
            continue
        results.append(result)
        print(f"  {result['bytes']:,} bytes in {result['elapsed_s']:.2f}s  "
              f"-> {result['mb_per_s']:.2f} MB/s  ({result['mbps']:.2f} Mbps)")

    if not results:
        print("\nNo successful downloads — cannot report a speed.")
        return 1

    print("")
    if any(r["bytes"] < MIN_USEFUL_BYTES for r in results):
        print(f"Note: file is under {MIN_USEFUL_BYTES:,} bytes; the result is noisy.")

    if args.runs > 1 and len(results) > 1:
        avg_mb = statistics.mean(r["mb_per_s"] for r in results)
        avg_mbps = statistics.mean(r["mbps"] for r in results)
        print(f"Average of {len(results)} run(s): {avg_mb:.2f} MB/s  ({avg_mbps:.2f} Mbps)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

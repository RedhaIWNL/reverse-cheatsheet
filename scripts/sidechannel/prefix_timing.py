#!/usr/bin/env python3
"""Automated byte-by-byte timing attack against an early-exit prefix oracle.

For each unknown position it builds full-length candidates
``known_prefix + guess + filler...``, tests every candidate in shuffled order
each round, and picks the byte whose timing is consistently slower (or faster
with ``--direction faster``). Reports per-position score, runner-up margin and
Mann-Whitney / Welch p-values so you can judge whether to take more samples.

The oracle template uses `{input}`, `{hex}`, or `{b64}` for the raw candidate
bytes, or pass `--stdin`. `--length` is the total input length in bytes
(including `--prefix` and `--suffix`); the target must not reject the length
before comparing.

Examples:
    # Early-exit byte comparison; known flag format, charset from static analysis
    python3 scripts/sidechannel/prefix_timing.py \\
        --cmd './challenge {input}' --length 32 --prefix 'flag{' --suffix '}' \\
        --charset 'abcdefghijklmnopqrstuvwxyz0123456789_}' --samples 25

    # Remote client script that reads one argument and prints/sends it
    python3 scripts/sidechannel/prefix_timing.py \\
        --cmd 'python3 client.py {input}' --length 24 --samples 50 --method median --json

    # Binary candidates via hex placeholder and raw charset file
    python3 scripts/sidechannel/prefix_timing.py \\
        --cmd './challenge --hex {hex}' --length 16 --charset-file bytes.bin --samples 20
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from common import (  # noqa: E402
    DEFAULT_CHARSET,
    OracleError,
    OracleTimeout,
    format_bytes,
    load_charset,
    load_filler,
    pin_cpu,
    text_to_bytes,
)
from timing_oracle import TimingOracle  # noqa: E402
from timing_stats import (  # noqa: E402
    mann_whitney_u,
    trimmed_mean,
    welch_t_test,
)


def score_samples(samples: list[int], method: str) -> float:
    if method == "median":
        return float(statistics.median(samples))
    if method == "mean":
        return float(sum(samples) / len(samples))
    if method == "trimmed":
        return float(trimmed_mean(samples))
    if method == "min":
        return float(min(samples))
    raise OracleError(f"unknown scoring method: {method}")


def _byte_label(value: int) -> str:
    ch = chr(value)
    if value == 0x20:
        return "space"
    if 33 <= value <= 126:
        return repr(ch)
    return f"\\x{value:02x}"


def run_attack(args) -> dict:
    if args.length < 1:
        raise OracleError("--length must be >= 1")
    if args.samples < 1:
        raise OracleError("--samples must be >= 1")
    if args.warmup < 0:
        raise OracleError("--warmup must be >= 0")
    if not (0 < args.alpha < 1):
        raise OracleError("--alpha must be between 0 and 1")
    if args.pin_cpu is not None:
        pin_cpu(args.pin_cpu)

    prefix_bytes = text_to_bytes(args.prefix)
    suffix_bytes = text_to_bytes(args.suffix)
    if len(prefix_bytes) + len(suffix_bytes) > args.length:
        raise OracleError(
            f"prefix ({len(prefix_bytes)} bytes) + suffix ({len(suffix_bytes)} bytes) "
            f"exceed --length {args.length}"
        )
    start = len(prefix_bytes)
    end = args.length - len(suffix_bytes)
    if start >= end:
        raise OracleError(
            f"no unknown positions to recover: prefix+suffix cover {start} of {args.length} bytes"
        )

    charset = load_charset(args.charset, args.charset_file, default=DEFAULT_CHARSET)
    if len(charset) < 2 and not args.quiet:
        print("warning: charset has only one byte; no runner-up statistics will be available", file=sys.stderr)
    filler = load_filler(args.filler, charset)

    oracle = TimingOracle(
        args.cmd,
        stdin_mode=args.stdin,
        shell=args.shell,
        timeout=args.timeout,
    )
    full_filler = bytes([filler]) * args.length
    for _ in range(args.warmup):
        oracle.time_once(full_filler)

    rng = random.Random(args.seed)
    result = bytearray(full_filler)
    result[0:len(prefix_bytes)] = prefix_bytes
    if suffix_bytes:
        result[args.length - len(suffix_bytes):] = suffix_bytes

    timeout_ns = int(args.timeout * 1_000_000_000)
    positions: list[dict] = []
    total_positions = end - start

    for step, pos in enumerate(range(start, end), 1):
        known = bytes(result[:pos])
        tail_len = args.length - pos - 1
        candidates = [known + bytes([c]) + bytes([filler]) * tail_len for c in charset]
        samples_by_idx: list[list[int]] = [[] for _ in charset]
        timeouts_by_idx = [0] * len(charset)

        for _round in range(args.samples):
            order = list(range(len(charset)))
            rng.shuffle(order)
            for idx in order:
                try:
                    elapsed = oracle.time_once(candidates[idx])
                except OracleTimeout:
                    elapsed = timeout_ns
                    timeouts_by_idx[idx] += 1
                samples_by_idx[idx].append(elapsed)

        scores = [score_samples(samples, args.method) for samples in samples_by_idx]
        prefer_higher = args.direction == "slower"
        ranking = sorted(
            range(len(charset)),
            key=lambda idx: scores[idx],
            reverse=prefer_higher,
        )
        best_idx = ranking[0]
        second_idx = ranking[1] if len(ranking) > 1 else None
        best_byte = charset[best_idx]
        result[pos] = best_byte
        best_score = scores[best_idx]

        runner_up = None
        margin = None
        p_mw = None
        p_welch = None
        significant = None
        if second_idx is not None:
            second_byte = charset[second_idx]
            second_score = scores[second_idx]
            margin = abs(best_score - second_score)
            mw = mann_whitney_u(samples_by_idx[best_idx], samples_by_idx[second_idx])
            welch = welch_t_test(samples_by_idx[best_idx], samples_by_idx[second_idx])
            p_mw = mw["p_value"]
            p_welch = welch["p_value"]
            significant = bool(p_mw < args.alpha)
            runner_up = {
                "char": _byte_label(second_byte),
                "byte": second_byte,
                "hex": f"{second_byte:02x}",
                "score_ns": second_score,
            }

        position_record = {
            "index": pos,
            "char": _byte_label(best_byte),
            "byte": best_byte,
            "hex": f"{best_byte:02x}",
            "score_ns": best_score,
            "runner_up": runner_up,
            "margin_ns": margin,
            "p_value_mann_whitney": p_mw,
            "p_value_welch": p_welch,
            "significant": significant,
            "timeouts": sum(timeouts_by_idx),
            "samples_ns": {
                _byte_label(charset[idx]): samples_by_idx[idx] for idx in range(len(charset))
            } if args.verbose else None,
        }
        if args.verbose:
            position_record["candidate_scores_ns"] = {
                _byte_label(charset[idx]): scores[idx] for idx in range(len(charset))
            }
        positions.append(position_record)

        if not args.quiet:
            msg = (
                f"[{step}/{total_positions}] pos={pos} "
                f"char={_byte_label(best_byte)} score={best_score:.0f} ns"
            )
            if runner_up is not None:
                msg += (
                    f" runner_up={runner_up['char']} margin={margin:.0f} ns "
                    f"p_mw={p_mw:.4g} p_welch={p_welch:.4g}"
                    f"{'' if significant else ' (NOT significant)'}"
                )
            print(msg, file=sys.stderr)

    result_bytes = bytes(result)
    displayed = format_bytes(result_bytes)
    significant_count = sum(1 for p in positions if p["significant"] is True)
    comparable = sum(1 for p in positions if p["significant"] is not None)
    return {
        "mode": "recover",
        "found": True,
        "result": displayed,
        "hex": result_bytes.hex(),
        "length": args.length,
        "prefix": format_bytes(prefix_bytes),
        "suffix": format_bytes(suffix_bytes),
        "charset_size": len(charset),
        "samples": args.samples,
        "warmup": args.warmup,
        "method": args.method,
        "direction": args.direction,
        "alpha": args.alpha,
        "seed": args.seed,
        "significant_positions": significant_count,
        "comparable_positions": comparable,
        "all_significant": significant_count == comparable if comparable else None,
        "positions": positions,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--cmd", required=True, help="command template with {input}/{hex}/{b64}, or use --stdin")
    parser.add_argument("--length", type=int, required=True, help="total input length in bytes, including prefix/suffix")
    parser.add_argument("--prefix", default="", help="known prefix bytes (text)")
    parser.add_argument("--suffix", default="", help="known suffix bytes (text)")
    parser.add_argument("--charset", default=None, help=f"candidate ASCII bytes (default {DEFAULT_CHARSET!r})")
    parser.add_argument("--charset-file", default=None, help="file of raw candidate bytes (order preserved, deduped)")
    parser.add_argument("--filler", default=None, help="one ASCII byte used after each guess (default: first charset byte)")
    parser.add_argument("--samples", type=int, default=20, help="rounds per position (default 20)")
    parser.add_argument("--warmup", type=int, default=1, help="discarded warmup runs (default 1)")
    parser.add_argument("--method", choices=["median", "mean", "trimmed", "min"], default="median",
                        help="score statistic per candidate (default median)")
    parser.add_argument("--direction", choices=["slower", "faster"], default="slower",
                        help="whether the correct prefix is slower or faster (default slower)")
    parser.add_argument("--alpha", type=float, default=0.05, help="significance threshold (default 0.05)")
    parser.add_argument("--stdin", action="store_true", help="feed candidate bytes on stdin")
    parser.add_argument("--shell", action="store_true", help="run template through a shell (inputs quoted)")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-run timeout in seconds (default 5)")
    parser.add_argument("--pin-cpu", type=int, default=None, help="pin oracle processes to this CPU number")
    parser.add_argument("--seed", type=int, default=0, help="RNG seed for candidate shuffling (default 0)")
    parser.add_argument("--verbose", action="store_true", help="include per-candidate scores/samples in JSON")
    parser.add_argument("--quiet", action="store_true", help="suppress progress/warnings on stderr")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        report = run_attack(args)
    except OracleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"result: {report['result']}")
        print(f"hex: {report['hex']}")
        if report["comparable_positions"]:
            print(
                f"significant positions: {report['significant_positions']}/"
                f"{report['comparable_positions']} (alpha={report['alpha']:g})"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

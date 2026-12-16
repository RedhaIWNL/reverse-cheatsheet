#!/usr/bin/env python3
"""Numeric side-channel oracle: instruction counts, VM steps, or any printed metric.

Instead of wall-clock time, this runs a command template and parses a number
from its output with ``--regex`` (first capture group). That number becomes the
oracle score: perfect for ``perf stat -e instructions`` against a movfuscated
or VM challenge, a patched step counter, or a deterministic checker metric.

Subcommands:
    measure  sample one input and report summary statistics
    rank     score a list of candidate inputs and rank them
    recover  recover an unknown prefix byte by byte from the metric

The template supports `{input}`, `{hex}`, `{b64}` or `--stdin`. Regex matching
is multiline, and thousands separators/underscores are stripped from the
matched number, so perf's CSV output works directly.

Examples:
    # perf stat instruction count (perf writes the metric to stderr)
    python3 scripts/sidechannel/metric_oracle.py measure \\
        --cmd 'perf stat -x, -e instructions:u -- ./challenge {input}' \\
        --regex '^([0-9,]+),,instructions' --input 'flag{a' --samples 3

    # Byte-by-byte recovery of an early-exit prefix comparison
    python3 scripts/sidechannel/metric_oracle.py recover \\
        --cmd 'perf stat -x, -e instructions:u -- ./challenge {input}' \\
        --regex '^([0-9,]+),,instructions' --length 32 \\
        --prefix 'flag{' --suffix '}' --charset 'abcdefghijklmnopqrstuvwxyz0123456789_}'

    # A patched/emulated VM that prints steps=N
    python3 scripts/sidechannel/metric_oracle.py recover \\
        --cmd './challenge_vm {input}' --regex 'steps=([0-9]+)' \\
        --length 16 --charset 'abcdef0123456789{}' --prefix 'flag{' --suffix '}'
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from common import (  # noqa: E402
    DEFAULT_CHARSET,
    OracleError,
    format_bytes,
    format_number,
    load_charset,
    load_filler,
    parse_metric,
    pin_cpu,
    prepare_command,
    read_lines_bytes,
    run_command,
    text_to_bytes,
)
from timing_stats import summarize  # noqa: E402


class MetricOracle:
    """Runs a command template and extracts a numeric metric from its output."""

    def __init__(
        self,
        template: str,
        regex: str | None = None,
        source: str = "both",
        stdin_mode: bool = False,
        shell: bool = False,
        timeout: float = 5.0,
    ):
        if timeout <= 0:
            raise OracleError("--timeout must be positive")
        self.template = template
        self.regex = regex
        self.source = source
        self.stdin_mode = stdin_mode
        self.shell = shell
        self.timeout = timeout
        prepare_command(template, b"", stdin_mode=stdin_mode, shell=shell)

    def measure_once(self, input_bytes: bytes):
        cmd, stdin_data = prepare_command(
            self.template, input_bytes, stdin_mode=self.stdin_mode, shell=self.shell
        )
        _elapsed, _rc, stdout, stderr = run_command(
            cmd, stdin_data, timeout=self.timeout, capture=True
        )
        return parse_metric(stdout, stderr, regex=self.regex, source=self.source)

    def sample(self, input_bytes: bytes, samples: int) -> list:
        if samples < 1:
            raise OracleError("--samples must be >= 1")
        return [self.measure_once(input_bytes) for _ in range(samples)]


def _resolve_input(text: str | None, path: str | None) -> bytes:
    if text is not None and path is not None:
        raise OracleError("use either --input or --input-file, not both")
    if path is not None:
        try:
            return Path(path).read_bytes()
        except OSError as exc:
            raise OracleError(f"cannot read input file: {exc}") from exc
    if text is None:
        return b""
    return text_to_bytes(text)


def _add_oracle_args(parser, default_samples: int):
    parser.add_argument("--cmd", required=True, help="command template with {input}/{hex}/{b64}, or use --stdin")
    parser.add_argument("--regex", default=None, help="regex whose first capture group is the metric")
    parser.add_argument("--source", choices=["stdout", "stderr", "both"], default="both",
                        help="where to search for the metric (default both)")
    parser.add_argument("--stdin", action="store_true", help="feed candidate bytes on stdin")
    parser.add_argument("--shell", action="store_true", help="run template through a shell (inputs quoted)")
    parser.add_argument("--timeout", type=float, default=10.0, help="per-run timeout in seconds (default 10)")
    parser.add_argument("--pin-cpu", type=int, default=None, help="pin oracle processes to this CPU number")
    parser.add_argument("--samples", type=int, default=default_samples, help=f"samples per input (default {default_samples})")
    parser.add_argument("--json", action="store_true")


def _validate_counts(samples: int) -> None:
    if samples < 1:
        raise OracleError("--samples must be >= 1")


def _summary_values(values: list) -> dict:
    stats = summarize(values)
    # Preserve original numeric values alongside summary for clarity.
    return {"stats": stats, "values": values}


def cmd_measure(args) -> int:
    _validate_counts(args.samples)
    if args.pin_cpu is not None:
        pin_cpu(args.pin_cpu)
    input_bytes = _resolve_input(args.input, args.input_file)
    oracle = MetricOracle(
        args.cmd, regex=args.regex, source=args.source,
        stdin_mode=args.stdin, shell=args.shell, timeout=args.timeout,
    )
    values = oracle.sample(input_bytes, args.samples)
    stats = summarize(values)
    if args.json:
        print(json.dumps({
            "mode": "measure",
            "input": format_bytes(input_bytes),
            "input_hex": input_bytes.hex(),
            "samples": args.samples,
            "stats": stats,
            "values": values,
        }, indent=2))
    else:
        print(
            f"input={format_bytes(input_bytes)!r}: n={stats['n']} "
            f"median={format_number(stats['median'])} mean={format_number(stats['mean'])} "
            f"min={format_number(stats['min'])} max={format_number(stats['max'])}"
        )
    return 0


def cmd_rank(args) -> int:
    _validate_counts(args.samples)
    if args.pin_cpu is not None:
        pin_cpu(args.pin_cpu)
    candidates: list[bytes] = []
    if args.candidates_file:
        candidates.extend(read_lines_bytes(args.candidates_file))
    if args.candidate:
        candidates.extend(text_to_bytes(value) for value in args.candidate)
    if not candidates:
        raise OracleError("provide --candidates-file and/or at least one --candidate")
    oracle = MetricOracle(
        args.cmd, regex=args.regex, source=args.source,
        stdin_mode=args.stdin, shell=args.shell, timeout=args.timeout,
    )
    entries = []
    for idx, candidate in enumerate(candidates):
        values = oracle.sample(candidate, args.samples)
        entries.append({
            "index": idx,
            "input": format_bytes(candidate),
            "hex": candidate.hex(),
            "score": statistics.median(values),
            "values": values,
        })
    entries.sort(key=lambda e: e["score"], reverse=not args.ascending)
    for rank_no, entry in enumerate(entries, 1):
        entry["rank"] = rank_no
    if args.json:
        print(json.dumps({
            "mode": "rank",
            "samples": args.samples,
            "order": "lowest-first" if args.ascending else "highest-first",
            "candidates": entries,
        }, indent=2))
    else:
        order_label = "lowest first" if args.ascending else "highest first"
        print(f"Ranked {len(entries)} candidates ({order_label}):")
        for entry in entries:
            print(
                f"  #{entry['rank']:2d} score={format_number(entry['score']):>14} "
                f"input={format_bytes(bytes.fromhex(entry['hex']))!r} hex={entry['hex']}"
            )
    return 0


def run_recover(args) -> dict:
    if args.length < 1:
        raise OracleError("--length must be >= 1")
    _validate_counts(args.samples)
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
    filler = load_filler(args.filler, charset)
    oracle = MetricOracle(
        args.cmd, regex=args.regex, source=args.source,
        stdin_mode=args.stdin, shell=args.shell, timeout=args.timeout,
    )

    result = bytearray(bytes([filler]) * args.length)
    result[0:len(prefix_bytes)] = prefix_bytes
    if suffix_bytes:
        result[args.length - len(suffix_bytes):] = suffix_bytes

    positions: list[dict] = []
    total_positions = end - start
    prefer_higher = args.prefer == "higher"

    for step, pos in enumerate(range(start, end), 1):
        known = bytes(result[:pos])
        tail_len = args.length - pos - 1
        scored = []
        for candidate_byte in charset:
            candidate = known + bytes([candidate_byte]) + bytes([filler]) * tail_len
            values = oracle.sample(candidate, args.samples)
            score = statistics.median(values)
            scored.append((candidate_byte, score, values))
        ranked = sorted(scored, key=lambda item: item[1], reverse=prefer_higher)
        best_byte, best_score, _best_values = ranked[0]
        result[pos] = best_byte
        runner_up = None
        margin = None
        if len(ranked) > 1:
            second_byte, second_score, _second_values = ranked[1]
            margin = abs(best_score - second_score)
            runner_up = {
                "byte": second_byte,
                "hex": f"{second_byte:02x}",
                "char": repr(chr(second_byte)) if 33 <= second_byte <= 126 else f"\\x{second_byte:02x}",
                "score": second_score,
            }
        record = {
            "index": pos,
            "byte": best_byte,
            "hex": f"{best_byte:02x}",
            "char": repr(chr(best_byte)) if 33 <= best_byte <= 126 else f"\\x{best_byte:02x}",
            "score": best_score,
            "runner_up": runner_up,
            "margin": margin,
        }
        if args.verbose:
            record["candidate_scores"] = {
                f"{b:02x}": score for b, score, _vals in scored
            }
        positions.append(record)
        if not args.quiet:
            msg = (
                f"[{step}/{total_positions}] pos={pos} char={record['char']} "
                f"score={format_number(best_score)}"
            )
            if runner_up is not None:
                msg += (
                    f" runner_up={runner_up['char']} margin={format_number(margin)}"
                )
            print(msg, file=sys.stderr)

    result_bytes = bytes(result)
    return {
        "mode": "recover",
        "found": True,
        "result": format_bytes(result_bytes),
        "hex": result_bytes.hex(),
        "length": args.length,
        "prefix": format_bytes(prefix_bytes),
        "suffix": format_bytes(suffix_bytes),
        "charset_size": len(charset),
        "samples": args.samples,
        "prefer": args.prefer,
        "positions": positions,
    }


def cmd_recover(args) -> int:
    report = run_recover(args)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"result: {report['result']}")
        print(f"hex: {report['hex']}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_measure = sub.add_parser("measure", help="sample one input")
    _add_oracle_args(p_measure, default_samples=3)
    group = p_measure.add_mutually_exclusive_group()
    group.add_argument("--input", help="input text (default empty)")
    group.add_argument("--input-file", help="file with raw input bytes")

    p_rank = sub.add_parser("rank", help="rank candidate inputs by metric")
    _add_oracle_args(p_rank, default_samples=1)
    p_rank.add_argument("--candidates-file", help="one candidate per line (raw bytes, no newline)")
    p_rank.add_argument("--candidate", action="append", help="candidate text (repeatable)")
    p_rank.add_argument("--ascending", action="store_true", help="lowest metric first (default highest first)")

    p_recover = sub.add_parser("recover", help="recover an unknown prefix byte by byte from the metric")
    _add_oracle_args(p_recover, default_samples=1)
    p_recover.add_argument("--length", type=int, required=True, help="total input length in bytes, including prefix/suffix")
    p_recover.add_argument("--prefix", default="", help="known prefix bytes (text)")
    p_recover.add_argument("--suffix", default="", help="known suffix bytes (text)")
    p_recover.add_argument("--charset", default=None, help=f"candidate ASCII bytes (default {DEFAULT_CHARSET!r})")
    p_recover.add_argument("--charset-file", default=None, help="file of raw candidate bytes (order preserved, deduped)")
    p_recover.add_argument("--filler", default=None, help="one ASCII byte used after each guess (default: first charset byte)")
    p_recover.add_argument("--prefer", choices=["higher", "lower"], default="higher",
                           help="whether matching prefixes produce a higher or lower metric (default higher)")
    p_recover.add_argument("--verbose", action="store_true", help="include per-candidate scores in JSON")
    p_recover.add_argument("--quiet", action="store_true", help="suppress progress on stderr")

    args = parser.parse_args(argv)
    try:
        if args.command == "measure":
            return cmd_measure(args)
        if args.command == "rank":
            return cmd_rank(args)
        if args.command == "recover":
            return cmd_recover(args)
    except OracleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

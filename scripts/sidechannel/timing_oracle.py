#!/usr/bin/env python3
"""Local timing harness for side-channel oracles and early-exit checkers.

Runs a command template with candidate inputs, measures wall-clock time per
invocation, and reports robust statistics. `measure` samples one input,
`compare` interleaves two inputs (drift-resistant A/B test) and `rank` runs a
shuffled candidate list round by round.

Template placeholders: `{input}` (raw bytes in argv), `{hex}` (hex string),
`{b64}` (base64), or pass `--stdin` to feed bytes on stdin. Without `--shell`
the template is split with `shlex.split` and no shell is involved.

Examples:
    python3 scripts/sidechannel/timing_oracle.py measure --cmd './challenge {input}' --input 'test' --samples 30
    python3 scripts/sidechannel/timing_oracle.py compare --cmd './challenge {input}' --a 'flag{a' --b 'flag{b' --samples 50
    python3 scripts/sidechannel/timing_oracle.py compare --cmd './challenge {input}' --a 'flag{a' --b 'flag{b' --pin-cpu 2 --json
    printf 'a\\nab\\nabc\\n' > /tmp/cands.txt
    python3 scripts/sidechannel/timing_oracle.py rank --cmd './challenge {input}' --candidates-file /tmp/cands.txt --samples 20
    python3 scripts/sidechannel/timing_oracle.py measure --cmd './challenge' --stdin --input 'test' --samples 10
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from common import (  # noqa: E402
    OracleError,
    OracleTimeout,
    format_bytes,
    pin_cpu,
    prepare_command,
    read_lines_bytes,
    run_command,
    text_to_bytes,
)
from timing_stats import (  # noqa: E402
    compare_groups,
    summarize,
)  # noqa: E402


class TimingOracle:
    """Measures wall-clock runtime (nanoseconds) of one command template."""

    def __init__(
        self,
        template: str,
        stdin_mode: bool = False,
        shell: bool = False,
        timeout: float = 5.0,
    ):
        if timeout <= 0:
            raise OracleError("--timeout must be positive")
        self.template = template
        self.stdin_mode = stdin_mode
        self.shell = shell
        self.timeout = timeout
        # Validate placeholders / stdin configuration up front.
        prepare_command(template, b"", stdin_mode=stdin_mode, shell=shell)

    def time_once(self, input_bytes: bytes) -> int:
        cmd, stdin_data = prepare_command(
            self.template, input_bytes, stdin_mode=self.stdin_mode, shell=self.shell
        )
        elapsed, _rc, _out, _err = run_command(
            cmd, stdin_data, timeout=self.timeout, capture=False
        )
        return elapsed

    def measure(self, input_bytes: bytes, samples: int, warmup: int = 0) -> list[int]:
        if samples < 1:
            raise OracleError("--samples must be >= 1")
        if warmup < 0:
            raise OracleError("--warmup must be >= 0")
        for _ in range(warmup):
            self.time_once(input_bytes)
        return [self.time_once(input_bytes) for _ in range(samples)]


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


def _resolve_ab(args) -> tuple[bytes, bytes]:
    if (args.a is None) == (args.a_file is None):
        raise OracleError("provide exactly one of --a or --a-file")
    if (args.b is None) == (args.b_file is None):
        raise OracleError("provide exactly one of --b or --b-file")
    return _resolve_input(args.a, args.a_file), _resolve_input(args.b, args.b_file)


def _add_common(parser, default_samples: int, default_warmup: int):
    parser.add_argument("--cmd", required=True, help="command template with {input}/{hex}/{b64}, or use --stdin")
    parser.add_argument("--stdin", action="store_true", help="feed candidate bytes on stdin")
    parser.add_argument("--shell", action="store_true", help="run template through a shell (inputs quoted)")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-run timeout in seconds (default 5)")
    parser.add_argument("--pin-cpu", type=int, default=None, help="pin oracle processes to this CPU number")
    parser.add_argument("--samples", type=int, default=default_samples, help=f"timed runs (default {default_samples})")
    parser.add_argument("--warmup", type=int, default=default_warmup, help=f"discarded warmup runs (default {default_warmup})")
    parser.add_argument("--json", action="store_true")


def _validate_counts(samples: int, warmup: int) -> None:
    if samples < 1:
        raise OracleError("--samples must be >= 1")
    if warmup < 0:
        raise OracleError("--warmup must be >= 0")


def _format_stats_line(label: str, stats: dict) -> str:
    return (
        f"{label}: n={stats['n']} median={stats['median']:.0f} ns "
        f"mean={stats['mean']:.0f} ns trimmed={stats['trimmed_mean']:.0f} ns "
        f"stdev={stats['stdev']:.0f} ns mad={stats['mad']:.0f} ns "
        f"min={stats['min']} max={stats['max']}"
    )


def cmd_measure(args) -> int:
    _validate_counts(args.samples, args.warmup)
    if args.pin_cpu is not None:
        pin_cpu(args.pin_cpu)
    input_bytes = _resolve_input(args.input, args.input_file)
    oracle = TimingOracle(args.cmd, stdin_mode=args.stdin, shell=args.shell, timeout=args.timeout)
    samples = oracle.measure(input_bytes, args.samples, args.warmup)
    stats = summarize(samples)
    if args.json:
        print(json.dumps({
            "mode": "measure",
            "input": format_bytes(input_bytes),
            "input_hex": input_bytes.hex(),
            "samples": args.samples,
            "warmup": args.warmup,
            "stats": stats,
            "samples_ns": samples,
        }, indent=2))
    else:
        print(_format_stats_line(repr(format_bytes(input_bytes)), stats))
    return 0


def cmd_compare(args) -> int:
    _validate_counts(args.samples, args.warmup)
    if args.pin_cpu is not None:
        pin_cpu(args.pin_cpu)
    a_bytes, b_bytes = _resolve_ab(args)
    oracle = TimingOracle(args.cmd, stdin_mode=args.stdin, shell=args.shell, timeout=args.timeout)
    for _ in range(args.warmup):
        oracle.time_once(a_bytes)
        oracle.time_once(b_bytes)
    rng = random.Random(args.seed)
    samples_a: list[int] = []
    samples_b: list[int] = []
    for _ in range(args.samples):
        # Randomize pair order each round so drift does not systematically bias A or B.
        if rng.random() < 0.5:
            samples_a.append(oracle.time_once(a_bytes))
            samples_b.append(oracle.time_once(b_bytes))
        else:
            samples_b.append(oracle.time_once(b_bytes))
            samples_a.append(oracle.time_once(a_bytes))
    report = compare_groups(
        samples_a,
        samples_b,
        alpha=args.alpha,
        bootstrap_iterations=args.bootstrap,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps({
            "mode": "compare",
            "input_a": format_bytes(a_bytes),
            "input_a_hex": a_bytes.hex(),
            "input_b": format_bytes(b_bytes),
            "input_b_hex": b_bytes.hex(),
            "samples": args.samples,
            "warmup": args.warmup,
            "seed": args.seed,
            **report,
            "samples_a_ns": samples_a,
            "samples_b_ns": samples_b,
        }, indent=2))
    else:
        print(f"A = {format_bytes(a_bytes)!r}  B = {format_bytes(b_bytes)!r}")
        print(_format_stats_line("A", report["a"]))
        print(_format_stats_line("B", report["b"]))
        print(
            f"A - B: median={report['diff_median']:+.0f} ns mean={report['diff_mean']:+.0f} ns "
            f"bootstrap_ci=[{report['bootstrap_ci']['lo']:+.0f}, "
            f"{report['bootstrap_ci']['hi']:+.0f}] ns"
        )
        w = report["welch"]
        t_text = "inf" if w["t"] is None else f"{w['t']:.3f}"
        print(f"Welch t: t={t_text} df={w['df']:.2f} p={w['p_value']:.4g} d={w['effect_d']}")
        mw = report["mann_whitney"]
        print(
            f"Mann-Whitney: U={mw['u_min']:.1f} z={mw['z']:.3f} p={mw['p_value']:.4g} "
            f"r={mw['rank_biserial']:+.3f}"
        )
        print(f"Verdict: {report['verdict']}")
    return 0


def cmd_rank(args) -> int:
    _validate_counts(args.samples, args.warmup)
    if args.pin_cpu is not None:
        pin_cpu(args.pin_cpu)
    candidates: list[bytes] = []
    if args.candidates_file:
        candidates.extend(read_lines_bytes(args.candidates_file))
    if args.candidate:
        candidates.extend(text_to_bytes(value) for value in args.candidate)
    if not candidates:
        raise OracleError("provide --candidates-file and/or at least one --candidate")
    oracle = TimingOracle(args.cmd, stdin_mode=args.stdin, shell=args.shell, timeout=args.timeout)
    for _ in range(args.warmup):
        for candidate in candidates:
            oracle.time_once(candidate)
    rng = random.Random(args.seed)
    samples_by_candidate: list[list[int]] = [[] for _ in candidates]
    for _ in range(args.samples):
        order = list(range(len(candidates)))
        rng.shuffle(order)
        for idx in order:
            samples_by_candidate[idx].append(oracle.time_once(candidates[idx]))
    entries = []
    for idx, (candidate, samples) in enumerate(zip(candidates, samples_by_candidate)):
        stats = summarize(samples)
        entries.append({
            "index": idx,
            "input": format_bytes(candidate),
            "hex": candidate.hex(),
            "stats": stats,
            "samples_ns": samples,
        })
    reverse = not args.ascending
    entries.sort(key=lambda e: e["stats"]["median"], reverse=reverse)
    for rank_no, entry in enumerate(entries, 1):
        entry["rank"] = rank_no
    if args.json:
        print(json.dumps({
            "mode": "rank",
            "samples": args.samples,
            "warmup": args.warmup,
            "seed": args.seed,
            "order": "fastest-first" if args.ascending else "slowest-first",
            "candidates": entries,
        }, indent=2))
    else:
        order_label = "fastest first" if args.ascending else "slowest first"
        print(f"Ranked {len(entries)} candidates ({order_label}, {args.samples} interleaved samples each):")
        for entry in entries:
            st = entry["stats"]
            print(
                f"  #{entry['rank']:2d} median={st['median']:>10.0f} ns "
                f"mean={st['mean']:>10.0f} ns mad={st['mad']:>8.0f} "
                f"input={format_bytes(bytes.fromhex(entry['hex']))!r} hex={entry['hex']}"
            )
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_measure = sub.add_parser("measure", help="measure one input repeatedly")
    _add_common(p_measure, default_samples=30, default_warmup=2)
    group = p_measure.add_mutually_exclusive_group()
    group.add_argument("--input", help="input text (default empty)")
    group.add_argument("--input-file", help="file with raw input bytes")

    p_compare = sub.add_parser("compare", help="interleaved A/B timing comparison with significance tests")
    _add_common(p_compare, default_samples=40, default_warmup=2)
    p_compare.add_argument("--a", help="input A text")
    p_compare.add_argument("--a-file", help="file with raw input A bytes")
    p_compare.add_argument("--b", help="input B text")
    p_compare.add_argument("--b-file", help="file with raw input B bytes")
    p_compare.add_argument("--alpha", type=float, default=0.05)
    p_compare.add_argument("--bootstrap", type=int, default=2000)
    p_compare.add_argument("--seed", type=int, default=0)

    p_rank = sub.add_parser("rank", help="interleaved ranking of candidate inputs")
    _add_common(p_rank, default_samples=20, default_warmup=1)
    p_rank.add_argument("--candidates-file", help="one candidate per line (raw bytes, no newline)")
    p_rank.add_argument("--candidate", action="append", help="candidate text (repeatable)")
    p_rank.add_argument("--ascending", action="store_true", help="fastest first (default slowest first)")
    p_rank.add_argument("--seed", type=int, default=0)

    args = parser.parse_args(argv)
    try:
        if args.command == "measure":
            return cmd_measure(args)
        if args.command == "compare":
            return cmd_compare(args)
        if args.command == "rank":
            return cmd_rank(args)
    except OracleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

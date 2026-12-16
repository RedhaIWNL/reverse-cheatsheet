#!/usr/bin/env python3
"""Robust statistics and significance tests for timing side channels.

Stdlib-only: robust summaries (median, MAD, trimmed mean, quantiles), Welch's
t-test, Mann-Whitney U (normal approximation with tie correction), Cohen's d
and a deterministic bootstrap CI for the median difference.

Examples:
    python3 scripts/sidechannel/timing_stats.py describe fast.txt slow.txt
    python3 scripts/sidechannel/timing_stats.py describe fast.txt slow.txt --json
    python3 scripts/sidechannel/timing_stats.py compare fast.txt slow.txt
    python3 scripts/sidechannel/timing_stats.py compare fast.txt slow.txt --alpha 0.01 --json
    printf '10\\n12\\n11\\n' | python3 scripts/sidechannel/timing_stats.py describe -
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


# --------------------------------------------------------------------- summary
def percentile(sorted_values: list[float], pct: float) -> float:
    """Linear-interpolated percentile (pct in 0..100) over sorted values."""
    if not sorted_values:
        raise ValueError("no samples")
    n = len(sorted_values)
    if n == 1:
        return float(sorted_values[0])
    k = (n - 1) * pct / 100.0
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(sorted_values[lo])
    frac = k - lo
    return float(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac)


def trimmed_mean(samples: list[float], proportion: float = 0.1) -> float:
    """Trim ``proportion`` from each tail and average what remains."""
    if not samples:
        raise ValueError("no samples")
    vals = sorted(float(x) for x in samples)
    trim = int(len(vals) * proportion)
    if len(vals) - 2 * trim < 1:
        return sum(vals) / len(vals)
    kept = vals[trim:len(vals) - trim]
    return sum(kept) / len(kept)


def summarize(samples) -> dict:
    """Return robust summary statistics for a sequence of numbers."""
    vals = [float(x) for x in samples]
    if not vals:
        raise ValueError("no samples")
    vals.sort()
    n = len(vals)
    mean = sum(vals) / n
    median = statistics.median(vals)
    stdev = statistics.stdev(vals) if n > 1 else 0.0
    q1 = percentile(vals, 25)
    q3 = percentile(vals, 75)
    mad = statistics.median([abs(v - median) for v in vals])
    return {
        "n": n,
        "min": vals[0],
        "max": vals[-1],
        "mean": mean,
        "median": median,
        "stdev": stdev,
        "sem": stdev / math.sqrt(n) if n else 0.0,
        "mad": mad,
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
        "p10": percentile(vals, 10),
        "p90": percentile(vals, 90),
        "trimmed_mean": trimmed_mean(vals),
    }


# ----------------------------------------------------------- distributions
def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for the incomplete beta function (Lentz)."""
    max_iter = 200
    eps = 3e-14
    fpmin = 1e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    ln_beta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    bt = math.exp(ln_beta + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_two_sided_p(t: float, df: float) -> float:
    """Two-sided p-value for Student's t with ``df`` degrees of freedom."""
    if df <= 0:
        raise ValueError("degrees of freedom must be positive")
    if t == 0:
        return 1.0
    x = df / (df + t * t)
    p = regularized_incomplete_beta(df / 2.0, 0.5, x)
    return min(1.0, max(0.0, p))


def welch_t_test(a, b) -> dict:
    """Welch's unequal-variance t-test for difference of means (a - b)."""
    sa = summarize(a)
    sb = summarize(b)
    n1, n2 = sa["n"], sb["n"]
    diff = sa["mean"] - sb["mean"]
    v1 = (sa["stdev"] ** 2) / n1
    v2 = (sb["stdev"] ** 2) / n2
    se = math.sqrt(v1 + v2)
    pooled_denom = n1 + n2 - 2
    if pooled_denom > 0:
        pooled_sd = math.sqrt(((n1 - 1) * sa["stdev"] ** 2 + (n2 - 1) * sb["stdev"] ** 2) / pooled_denom)
    else:
        pooled_sd = 0.0
    if pooled_sd > 0:
        effect_d = diff / pooled_sd
    else:
        effect_d = 0.0 if diff == 0 else None

    if se == 0.0:
        if diff == 0.0:
            return {
                "t": 0.0,
                "df": float(max(1, n1 + n2 - 2)),
                "p_value": 1.0,
                "diff": 0.0,
                "se": 0.0,
                "effect_d": 0.0,
            }
        return {
            "t": None,
            "df": float(max(1, n1 + n2 - 2)),
            "p_value": 0.0,
            "diff": diff,
            "se": 0.0,
            "effect_d": effect_d,
        }

    term1 = (v1 ** 2) / (n1 - 1) if n1 > 1 and v1 > 0 else 0.0
    term2 = (v2 ** 2) / (n2 - 1) if n2 > 1 and v2 > 0 else 0.0
    denom = term1 + term2
    df = ((v1 + v2) ** 2) / denom if denom > 0 else float(max(1, n1 + n2 - 2))
    t = diff / se
    return {
        "t": t,
        "df": df,
        "p_value": student_t_two_sided_p(t, df),
        "diff": diff,
        "se": se,
        "effect_d": effect_d,
    }


def mann_whitney_u(a, b) -> dict:
    """Two-sided Mann-Whitney U test (normal approximation, tie corrected).

    ``rank_biserial`` is positive when group A tends to have larger values.
    """
    a_vals = [float(x) for x in a]
    b_vals = [float(x) for x in b]
    n1, n2 = len(a_vals), len(b_vals)
    if n1 == 0 or n2 == 0:
        raise ValueError("both groups need at least one sample")
    combined = sorted([(v, 1) for v in a_vals] + [(v, 0) for v in b_vals], key=lambda x: x[0])
    rank_sum_a = 0.0
    ties: list[int] = []
    i = 0
    total = n1 + n2
    while i < total:
        j = i + 1
        while j < total and combined[j][0] == combined[i][0]:
            j += 1
        group_size = j - i
        if group_size > 1:
            ties.append(group_size)
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            if combined[k][1] == 1:
                rank_sum_a += avg_rank
        i = j
    u_a = rank_sum_a - n1 * (n1 + 1) / 2.0
    u_b = n1 * n2 - u_a
    mean_u = n1 * n2 / 2.0
    tie_correction = sum(t ** 3 - t for t in ties)
    if total > 1:
        variance = (n1 * n2 / 12.0) * ((total + 1) - tie_correction / (total * (total - 1)))
    else:
        variance = 0.0
    sigma = math.sqrt(max(0.0, variance))
    if sigma == 0.0:
        z = 0.0
        p_value = 1.0 if u_a == mean_u else 0.0
    else:
        delta = abs(u_a - mean_u) - 0.5
        if delta < 0:
            delta = 0.0
        z = delta / sigma
        p_value = math.erfc(z / math.sqrt(2.0))
    rank_biserial = 2.0 * u_a / (n1 * n2) - 1.0
    return {
        "u_a": u_a,
        "u_b": u_b,
        "u_min": min(u_a, u_b),
        "z": z,
        "p_value": p_value,
        "rank_biserial": rank_biserial,
        "method": "normal-approx-tie-corrected",
    }


def bootstrap_diff_ci(a, b, conf: float = 0.95, iterations: int = 2000, seed: int = 0) -> dict:
    """Deterministic bootstrap CI for the difference of medians (a - b)."""
    a_vals = [float(x) for x in a]
    b_vals = [float(x) for x in b]
    if not a_vals or not b_vals:
        raise ValueError("both groups need at least one sample")
    rng = random.Random(seed)
    diffs = []
    for _ in range(iterations):
        med_a = statistics.median(rng.choices(a_vals, k=len(a_vals)))
        med_b = statistics.median(rng.choices(b_vals, k=len(b_vals)))
        diffs.append(med_a - med_b)
    diffs.sort()
    alpha = (1.0 - conf) / 2.0
    return {
        "conf": conf,
        "iterations": iterations,
        "lo": percentile(diffs, alpha * 100.0),
        "hi": percentile(diffs, (1.0 - alpha) * 100.0),
    }


def compare_groups(a, b, alpha: float = 0.05, bootstrap_iterations: int = 2000, seed: int = 0) -> dict:
    """Full comparison report: summaries, Welch, Mann-Whitney, bootstrap CI."""
    sa = summarize(a)
    sb = summarize(b)
    welch = welch_t_test(a, b)
    mw = mann_whitney_u(a, b)
    boot = bootstrap_diff_ci(a, b, iterations=bootstrap_iterations, seed=seed)
    diff_median = sa["median"] - sb["median"]
    if mw["p_value"] < alpha:
        if diff_median > 0:
            verdict = f"A is slower/larger than B (median difference {diff_median:+.0f})"
        elif diff_median < 0:
            verdict = f"B is slower/larger than A (median difference {diff_median:+.0f})"
        else:
            verdict = "significant difference in rank but equal medians"
    else:
        verdict = f"inconclusive: no significant difference at alpha={alpha:g} (p_mw={mw['p_value']:.4g})"
    return {
        "a": sa,
        "b": sb,
        "diff_median": diff_median,
        "diff_mean": sa["mean"] - sb["mean"],
        "welch": welch,
        "mann_whitney": mw,
        "bootstrap_ci": boot,
        "alpha": alpha,
        "verdict": verdict,
    }


# ---------------------------------------------------------------------- CLI
def read_samples(path: str) -> list[float]:
    if path == "-":
        text = sys.stdin.read()
    else:
        try:
            text = Path(path).read_text()
        except OSError as exc:
            raise SystemExit(f"error: cannot read {path}: {exc}") from exc
    values: list[float] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        for token in line.replace(",", " ").split():
            try:
                values.append(float(token))
            except ValueError as exc:
                raise SystemExit(f"error: {path}:{line_no}: not a number: {token!r}") from exc
    if not values:
        raise SystemExit(f"error: no numeric samples in {path}")
    return values


def format_summary(label: str, s: dict, unit: str = "") -> str:
    u = f" {unit}" if unit else ""
    return (
        f"{label}: n={s['n']} min={s['min']:.3f}{u} median={s['median']:.3f}{u} "
        f"mean={s['mean']:.3f}{u} trimmed={s['trimmed_mean']:.3f}{u} "
        f"stdev={s['stdev']:.3f}{u} mad={s['mad']:.3f}{u} "
        f"iqr={s['iqr']:.3f}{u} p10={s['p10']:.3f}{u} p90={s['p90']:.3f}{u}"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_desc = sub.add_parser("describe", help="summarize one or more sample files (- for stdin)")
    p_desc.add_argument("files", nargs="+")
    p_desc.add_argument("--json", action="store_true")
    p_desc.add_argument("--raw", action="store_true", help="include raw samples in JSON")

    p_cmp = sub.add_parser("compare", help="compare two sample files with significance tests")
    p_cmp.add_argument("file_a")
    p_cmp.add_argument("file_b")
    p_cmp.add_argument("--alpha", type=float, default=0.05)
    p_cmp.add_argument("--bootstrap", type=int, default=2000, help="bootstrap iterations")
    p_cmp.add_argument("--seed", type=int, default=0)
    p_cmp.add_argument("--json", action="store_true")
    p_cmp.add_argument("--raw", action="store_true", help="include raw samples in JSON")

    args = parser.parse_args(argv)
    try:
        if args.command == "describe":
            results = []
            for path in args.files:
                samples = read_samples(path)
                s = summarize(samples)
                results.append({"file": path, "stats": s})
                if not args.json:
                    print(format_summary(path, s))
            if args.json:
                payload = {"mode": "describe", "results": results}
                if args.raw:
                    for item, path in zip(results, args.files):
                        item["samples"] = read_samples(path)
                print(json.dumps(payload, indent=2))
            return 0

        if args.command == "compare":
            a = read_samples(args.file_a)
            b = read_samples(args.file_b)
            report = compare_groups(a, b, alpha=args.alpha, bootstrap_iterations=args.bootstrap, seed=args.seed)
            if args.json:
                payload = {"mode": "compare", "file_a": args.file_a, "file_b": args.file_b, **report}
                if args.raw:
                    payload["samples_a"] = a
                    payload["samples_b"] = b
                print(json.dumps(payload, indent=2))
            else:
                print(format_summary(args.file_a, report["a"]))
                print(format_summary(args.file_b, report["b"]))
                print(
                    f"difference: median={report['diff_median']:+.3f} "
                    f"mean={report['diff_mean']:+.3f} "
                    f"bootstrap_ci=[{report['bootstrap_ci']['lo']:+.3f}, "
                    f"{report['bootstrap_ci']['hi']:+.3f}] "
                    f"({report['bootstrap_ci']['conf'] * 100:.0f}%)"
                )
                w = report["welch"]
                t_text = "inf" if w["t"] is None else f"{w['t']:.3f}"
                print(f"Welch t: t={t_text} df={w['df']:.2f} p={w['p_value']:.4g} d={w['effect_d']}")
                mw = report["mann_whitney"]
                print(
                    f"Mann-Whitney: U={mw['u_min']:.1f} z={mw['z']:.3f} "
                    f"p={mw['p_value']:.4g} r={mw['rank_biserial']:+.3f}"
                )
                print(f"Verdict: {report['verdict']}")
            return 0
    except (ValueError, SystemExit) as exc:
        if isinstance(exc, SystemExit):
            raise
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

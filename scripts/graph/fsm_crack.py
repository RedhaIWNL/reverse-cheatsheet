#!/usr/bin/env python3
"""Crack flag checkers shaped like finite-state machines (char-by-char transitions).

This is the "rocket" / switch-case graph pattern: every input character moves
from one state to another; reaching an accepting state means correct input.
Instead of guessing, model the transitions as a graph and search it.

JSON spec:
    {
      "start": "S",
      "accept": ["WIN"],
      "alphabet": "abcdefghijklmnopqrstuvwxyz0123456789_{}",   # optional, defines order
      "transitions": {
        "S": {"f": "s1"},
        "s1": {"l": "s2", "x": "DEAD"},
        "s2": {"a": "s3"},
        "s3": {"g": "s4"},
        "s4": {"{": "s5"},
        "s5": {"}": "WIN"}
      },
      "reject": ["DEAD"],          # optional states to skip
      "exact_length": 7,           # optional: require this input length
      "visit_all": false,          # optional: must visit every listed state at least once
      "min_len": 1                 # optional, default 1
    }

Transitions may also be a list of [from, char, to] triples. For transitions
lifted from a real binary, write a tiny Python adapter if the transition
depends on more than the current state (e.g. index/memory) and use BFS/Dijkstra
over the augmented state yourself; the search loop here is the template.

Examples:
    python3 scripts/graph/fsm_crack.py templates/fsm_example.json
    python3 scripts/graph/fsm_crack.py spec.json --json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import deque
from pathlib import Path


def load_spec(path: str) -> dict:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    spec = json.loads(text)
    trans = spec.get("transitions", {})
    if isinstance(trans, list):
        table: dict[str, dict[str, str]] = {}
        for row in trans:
            if len(row) != 3:
                raise ValueError("transition triples must be [from, char, to]")
            frm, ch, to = row
            if len(str(ch)) != 1:
                raise ValueError(f"transition character must be one character, got {ch!r}")
            table.setdefault(str(frm), {})[str(ch)] = str(to)
        trans = table
    if not isinstance(trans, dict):
        raise ValueError("transitions must be an object or a list of triples")
    clean: dict[str, dict[str, str]] = {}
    for frm, edges in trans.items():
        if len(frm) == 0:
            raise ValueError("state names must be non-empty")
        clean[str(frm)] = {str(ch): str(to) for ch, to in edges.items() if len(str(ch)) == 1}
    spec["transitions"] = clean
    states = set(clean) | {to for edges in clean.values() for to in edges.values()}
    if "start" not in spec:
        raise ValueError("spec needs a 'start' state")
    spec["start"] = str(spec["start"])
    if spec["start"] not in states:
        states.add(spec["start"])
    spec["accept"] = [str(x) for x in spec.get("accept", [])]
    spec["reject"] = [str(x) for x in spec.get("reject", [])]
    spec["_states"] = sorted(states)
    missing_accept = [a for a in spec["accept"] if a not in states]
    if missing_accept:
        raise ValueError(f"accept states not present in transitions: {missing_accept}")
    # Alphabet defines ordering. Any transition character omitted from it is
    # still allowed, appended in ASCII order, so a partial alphabet never
    # silently drops edges.
    all_chars = sorted({ch for edges in clean.values() for ch in edges})
    if spec.get("alphabet"):
        alphabet = list(dict.fromkeys(str(spec["alphabet"])))
        alphabet += [ch for ch in all_chars if ch not in set(alphabet)]
    else:
        alphabet = all_chars
    spec["_alphabet"] = alphabet
    spec["_rank"] = {ch: i for i, ch in enumerate(alphabet)}
    return spec


def solve_fsm(spec: dict) -> dict:
    start = spec["start"]
    trans = spec["transitions"]
    accept = set(spec["accept"])
    reject = set(spec["reject"])
    states = spec["_states"]
    rank = spec["_rank"]
    visit_all = bool(spec.get("visit_all"))
    exact = spec.get("exact_length")
    min_len = int(spec.get("min_len", 1))
    if exact is not None:
        exact = int(exact)
        if exact < 0 or exact > 1000:
            raise ValueError("exact_length must be between 0 and 1000")
    if visit_all and len(states) > 20:
        raise ValueError("visit_all supports at most 20 states (bitmask state space)")
    full_mask = (1 << len(states)) - 1
    idx = {s: i for i, s in enumerate(states)}
    start_mask = (1 << idx[start]) if visit_all else 0

    def edges_of(state: str):
        edges = [(ch, to) for ch, to in trans.get(state, {}).items() if to not in reject and ch in rank]
        edges.sort(key=lambda e: rank[e[0]])
        return edges

    def is_accept(state: str, mask: int, length: int) -> bool:
        if state not in accept:
            return False
        if length < min_len:
            return False
        if visit_all and mask != full_mask:
            return False
        return True

    if exact is not None:
        # Dynamic programming by length. For each (state, mask), keep the
        # smallest prefix under the alphabet order; this preserves exact-length
        # solvability (future depends only on state/mask/remaining length).
        def order_key(s: str):
            return tuple(rank.get(ch, 10**9) for ch in s)

        layer: dict[tuple[str, int], str] = {(start, start_mask): ""}
        for _depth in range(exact):
            nxt: dict[tuple[str, int], str] = {}
            for (state, mask), prefix in layer.items():
                for ch, to in edges_of(state):
                    nm = mask | (1 << idx[to]) if visit_all else 0
                    cand = prefix + ch
                    key = (to, nm)
                    old = nxt.get(key)
                    if old is None or order_key(cand) < order_key(old):
                        nxt[key] = cand
            layer = nxt
            if not layer:
                break
        candidates = [prefix for (state, mask), prefix in layer.items() if is_accept(state, mask, exact)]
        if not candidates:
            return {"found": False, "reason": f"no accepting path of exact length {exact}"}
        best = min(candidates, key=order_key)
        return _result(best, start, trans, exact)

    # Shortest path with lexicographic tie-break: plain BFS (FIFO) with edges in
    # alphabet order. visited key includes the visit mask when required.
    start_node = (start, start_mask)
    q = deque([(start, start_mask, "")])
    visited = {start_node}
    while q:
        state, mask, prefix = q.popleft()
        if is_accept(state, mask, len(prefix)):
            return _result(prefix, start, trans, len(prefix))
        for ch, to in edges_of(state):
            nm = mask | (1 << idx[to]) if visit_all else 0
            node = (to, nm)
            if node in visited:
                continue
            visited.add(node)
            q.append((to, nm, prefix + ch))
    return {"found": False, "reason": "no accepting path reachable (check transitions/accept states)"}


def _result(prefix: str, start: str, trans: dict, length: int) -> dict:
    states = [start]
    cur = start
    for ch in prefix:
        cur = trans[cur][ch]
        states.append(cur)
    return {"found": True, "input": prefix, "length": length, "states": states}


def main() -> int:
    ap = argparse.ArgumentParser(description="BFS/DP solver for finite-state flag checkers.")
    ap.add_argument("spec", help="JSON spec file, or '-' for stdin")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        spec = load_spec(args.spec)
        res = solve_fsm(spec)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["found"]:
        print(f"input: {res['input']}")
        print(f"length: {res['length']}")
        print("states: " + " -> ".join(res["states"]))
    else:
        print(f"not found: {res.get('reason', 'no accepting path')}")
    return 0 if res["found"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

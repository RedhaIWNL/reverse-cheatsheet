#!/usr/bin/env python3
"""Grid maze/path solver (BFS/Dijkstra) for mazes extracted from RE challenges.

Map characters:
    S          start
    G or E     goal/exit
    #          wall
    0-9        open cell with entry cost equal to the digit (0 is free)
    . or space open cell (cost 0)
Any other character is treated as an open cell (cost 0).

Examples:
    python3 scripts/graph/grid_path.py maze.txt
    python3 scripts/graph/grid_path.py maze.txt --json
    python3 scripts/graph/grid_path.py weighted.txt --diagonal
    python3 scripts/graph/grid_path.py custom.txt --start 0,0 --goal 9,9
"""

from __future__ import annotations

import argparse
import heapq
import json
import sys
from pathlib import Path

DIRS4 = [(-1, 0, "U"), (1, 0, "D"), (0, -1, "L"), (0, 1, "R")]
DIRS8 = DIRS4 + [(-1, -1, "UL"), (-1, 1, "UR"), (1, -1, "DL"), (1, 1, "DR")]


def cell_cost(ch: str) -> int:
    return int(ch) if ch.isdigit() else 0


def solve_grid(lines: list[str], start: tuple[int, int] | None = None, goal: tuple[int, int] | None = None,
               diagonal: bool = False) -> dict:
    grid = [list(line) for line in lines]
    rows, cols = len(grid), max((len(r) for r in grid), default=0)
    if rows == 0 or cols == 0:
        raise ValueError("empty map")
    starts, goals = [], []
    for r, row in enumerate(grid):
        for c, ch in enumerate(row):
            if ch == "S":
                starts.append((r, c))
            elif ch in ("G", "E"):
                goals.append((r, c))
    if start is None:
        if not starts:
            raise ValueError("no start 'S' on map (or pass --start R,C)")
        start = starts[0]
    if goal is None:
        if not goals:
            raise ValueError("no goal 'G'/'E' on map (or pass --goal R,C)")
        goal = goals[0]
    def inside(r: int, c: int) -> bool:
        return 0 <= r < rows and 0 <= c < len(grid[r])
    if not inside(*start) or not inside(*goal):
        raise ValueError("start or goal is outside the map")
    if grid[start[0]][start[1]] == "#" or grid[goal[0]][goal[1]] == "#":
        raise ValueError("start or goal is a wall")
    dirs = DIRS8 if diagonal else DIRS4
    # Dijkstra with lexicographic priority (cost, steps, row, col). With no
    # digit costs all weights are 0, so this reduces to BFS on step count.
    pq = [(0, 0, start[0], start[1])]
    best: dict[tuple[int, int], tuple[int, int]] = {start: (0, 0)}
    parent: dict[tuple[int, int], tuple[int, int] | None] = {start: None}
    move_used: dict[tuple[int, int], str] = {}
    while pq:
        cost, steps, r, c = heapq.heappop(pq)
        if (cost, steps) != best.get((r, c)):
            continue
        if (r, c) == goal:
            break
        for dr, dc, mv in dirs:
            nr, nc = r + dr, c + dc
            if not inside(nr, nc) or grid[nr][nc] == "#":
                continue
            w = cell_cost(grid[nr][nc])
            cand = (cost + w, steps + 1)
            if (nr, nc) not in best or cand < best[(nr, nc)]:
                best[(nr, nc)] = cand
                parent[(nr, nc)] = (r, c)
                move_used[(nr, nc)] = mv
                heapq.heappush(pq, (cand[0], cand[1], nr, nc))
    if goal not in best:
        return {"found": False, "start": list(start), "goal": list(goal), "rows": rows, "cols": cols}
    path = []
    cur: tuple[int, int] | None = goal
    while cur is not None:
        path.append(cur)
        cur = parent[cur]
    path.reverse()
    moves = [move_used[path[i]] for i in range(1, len(path))]
    cost, steps = best[goal]
    # Overlay path (keep S/G/E markers, mark intermediate cells with '*').
    overlay = [list(line.ljust(cols)) for line in lines]
    for r, c in path[1:-1]:
        overlay[r][c] = "*"
    return {
        "found": True, "start": list(start), "goal": list(goal), "cost": cost, "steps": steps,
        "moves": "".join(moves), "path": [list(p) for p in path],
        "overlay": ["".join(row) for row in overlay], "rows": rows, "cols": cols,
    }


def parse_pos(text: str) -> tuple[int, int]:
    parts = text.replace(" ", "").split(",")
    if len(parts) != 2:
        raise ValueError("position must look like ROW,COL (0-based)")
    return int(parts[0], 0), int(parts[1], 0)


def main() -> int:
    ap = argparse.ArgumentParser(description="Solve a grid maze with BFS/Dijkstra (digits are movement costs).")
    ap.add_argument("map", type=Path, help="map file; use '-' for stdin")
    ap.add_argument("--start", help="override start as ROW,COL (0-based)")
    ap.add_argument("--goal", help="override goal as ROW,COL (0-based)")
    ap.add_argument("--diagonal", action="store_true", help="allow 8-directional movement")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        raw = sys.stdin.read() if str(args.map) == "-" else args.map.read_text(encoding="utf-8")
        # Only strip trailing newlines; leading spaces can be map cells.
        lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        while lines and lines[-1] == "":
            lines.pop()
        while lines and lines[0] == "":
            lines.pop(0)
        start = parse_pos(args.start) if args.start else None
        goal = parse_pos(args.goal) if args.goal else None
        res = solve_grid(lines, start, goal, args.diagonal)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    elif not res["found"]:
        print("no path found")
    else:
        print(f"cost={res['cost']} steps={res['steps']} moves={res['moves']}")
        print("\n".join(res["overlay"]))
    return 0 if res["found"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

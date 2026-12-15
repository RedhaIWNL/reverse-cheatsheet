# 07 · Graphs, mazes and state machines

A surprising number of "reverse engineering" challenges are graph problems wearing a binary costume: a maze hidden in a data table, a flag checker that moves between states per character, a network of switch cases, or a puzzle with dependencies. Recognizing the graph lets you replace guesswork with BFS, Dijkstra or DP.

[Scripts: grid_path.py](../scripts/graph/grid_path.py) · [fsm_crack.py](../scripts/graph/fsm_crack.py) · [Z3](06-symbolic-execution.md) · [Custom VMs](08-custom-vm.md)

## 1. Recognize the graph

| Clue in the binary / data | Graph interpretation | Tool |
|---|---|---|
| 2-D array of bytes, chars `#`/`.`/`S`/`G`, `maze`, `grid` | Grid graph | `grid_path.py`, BFS/Dijkstra |
| Each cell has 4 direction bits/bytes | Maze with walls encoded per cell | Decode neighbors, then BFS |
| Input character selects next `state` in a switch/if-chain | Finite automaton (FSM) | `fsm_crack.py` or custom BFS |
| Each character moves a state; success when state == accept | Shortest path in state graph | `fsm_crack.py` |
| Huge switch with computed goto / jump table | Control-flow graph | Enumerate targets, follow edges |
| Function calls another by index from a table | State machine / threaded VM | Lift table + dispatch |
| "Node", "edge", "cost", "distance", adjacency matrix | Weighted graph | Dijkstra / Floyd–Warshall |
| Puzzle with objects, keys, dependencies | State-space search | BFS with visited set, or DP over bitmask |
| Lights Out / toggle grid over XOR | Linear system over GF(2) | Gaussian elimination |

The question to ask: **"What is a state, and what are the transitions?"** If a state is just a position or automaton state, graph search is polynomial and instant. If a state needs extra information (collected keys, remaining resources, current time), add that to the state key.

## 2. Grid mazes

### Extract

- **Text in the binary:** `strings -a -t x challenge | less`, or view the data buffer in Ghidra/IDA; copy into a map file.
- **Array in `.data`/`.rodata`:** find its address from xrefs in the maze-printing/movement code; dump it with GDB (`dump binary memory maze.bin ADDR ADDR+LEN`) or from the file via [patch_bytes.py](../scripts/patch_bytes.py) `--show` + a small Python slice.
- **Generated at runtime:** break after generation/decryption, dump the buffer, identify row width and symbols.

### Solve with `grid_path.py`

Map characters:

| Char | Meaning |
|---|---|
| `S` | Start |
| `G` or `E` | Goal |
| `#` | Wall |
| `0`–`9` | Open cell with entry cost equal to the digit (Dijkstra) |
| `.` or space | Open cell, cost 0 |
| anything else | Open cell, cost 0 |

```bash
python3 scripts/graph/grid_path.py maze.txt
python3 scripts/graph/grid_path.py weighted.txt --json
python3 scripts/graph/grid_path.py custom.txt --start 0,0 --goal 9,9 --diagonal
```

Example:

```text
#########
#S..#..G#
#.#.#.#.#
#.#...#.#
#.#####.#
#.......#
#########
```

```text
$ python3 scripts/graph/grid_path.py maze.txt
cost=0 steps=10 moves=RRDDRRUURR
#########
#S**#**G#
#.#*#*#.#
#.#***#.#
#.#####.#
#.......#
#########
```

- Without digits, the solver is BFS on step count (Dijkstra with zero costs and `(cost, steps)` priority).
- With digits, it minimizes total cost first, then steps. If the challenge expects a different objective ("fewest moves", "most coins"), modify the cost function.
- Use `--json` to get `path`, `moves`, `cost`, `steps`, and `overlay` for scripting the flag format.
- The moves are `U/D/L/R` (and `UL/UR/DL/DR` with `--diagonal`). Map them to the challenge's encoding (`wasd`, digits, arrows) in your solve script.

If the map is not directly printable (wall bits, integer cells, 2-D arrays), decode it into a text grid in Python and write a temporary map file. Large mazes (hundreds × hundreds) are still instant with Dijkstra.

### Other maze variants

- **Movement rules differ per cell:** rewrite the neighbor function. The graph search skeleton stays the same.
- **Interactive/time-limited maze over a socket:** parse the grid from the service, solve with BFS, and send moves. Make sure you parse the coordinate convention correctly (row/col vs x/y).
- **Maze + flag decryption:** the solved path may be used as a key or input to a second stage. Verify by running the binary with the path.

## 3. State-machine flag checkers

The classic pattern ("rocket" checker):

```c
int check(char *s) {
    int state = 0;
    for (int i = 0; s[i]; i++) {
        switch (state) {
            case 0: if (s[i] == 'f') state = 1; else return 0; break;
            case 1: if (s[i] == 'l') state = 2; else return 0; break;
            ...
            case N: if (s[i] == '}') state = WIN; else return 0; break;
        }
    }
    return state == WIN;
}
```

Variants include multiple valid outgoing characters per state, cycles, dead states, fixed length, or required visits to special states. Model it as JSON and let [fsm_crack.py](../scripts/graph/fsm_crack.py) search it.

### Spec format

```json
{
  "start": "S",
  "accept": ["WIN"],
  "alphabet": "flag{}_abcdefghijklmnopqrstuvwxyz0123456789",
  "transitions": {
    "S": {"f": "A", "x": "DEAD"},
    "A": {"l": "B"},
    "B": {"a": "C"},
    "C": {"g": "D"},
    "D": {"{": "E"},
    "E": {"}": "WIN"},
    "DEAD": {"f": "DEAD", "x": "DEAD"}
  },
  "reject": ["DEAD"],
  "exact_length": null,
  "visit_all": false,
  "min_len": 1
}
```

- `transitions` can also be a list of `[from, char, to]` triples.
- `alphabet` defines traversal order for lexicographic tie-breaking. Any transition character omitted from `alphabet` is still allowed, appended in ASCII order.
- `exact_length` requires the accepted input to have exactly that length (DP by length). `visit_all` requires visiting every state at least once (bitmask state augmentation, max 20 states). `reject` states are never entered during search.
- Without `exact_length`, the solver does BFS ordered by `alphabet`, returning the shortest accepted string and, among shortest, the lexicographically first under that alphabet order. With `exact_length`, it uses layered DP keeping the best prefix per `(state, mask)`.
- `min_len` (default 1) avoids returning the empty string when `start` is also accepting.

```bash
python3 scripts/graph/fsm_crack.py templates/fsm_example.json
# input: flag{fsm_123}
# states: S -> A -> B -> C -> D -> E -> E1 -> E2 -> E3 -> E4 -> E5 -> E6 -> E7 -> WIN

python3 scripts/graph/fsm_crack.py spec.json --json
```

### Lifting the FSM from a real binary

1. Open the checker function in Ghidra/r2. Identify the loop variable `state` and the character index.
2. For each `case`/state, record `(state, char, next_state)` for every branch that does not return failure or fall to a failure block.
3. Find all accepting values of `state` (often the final `return state == X` or a block that prints "correct").
4. If the state is computed arithmetically (e.g., `state = state * 31 + ch`), it is not a finite small automaton; use Z3 instead of listing states.
5. If transitions depend on the index `i`, either include `(state, i)` in the node or use a custom BFS/Dijkstra over augmented states.

### General BFS/Dijkstra template for richer checkers

When the spec is not enough, write a tiny search over your own state representation:

```python
from collections import deque

def neighbors(state):
    # state = whatever you need: (position, keys_mask, step_index, ...)
    # yield (next_state, char_used) pairs
    ...

def solve(start, is_goal):
    q = deque([start])
    parent = {start: None}
    via = {}
    while q:
        s = q.popleft()
        if is_goal(s):
            chars = []
            while parent[s] is not None:
                chars.append(via[s])
                s = parent[s]
            return "".join(reversed(chars))
        for ns, ch in neighbors(s):
            if ns not in parent:
                parent[ns] = s
                via[ns] = ch
                q.append(ns)
    return None
```

- Use `heapq` instead of `deque` when transitions have different costs (Dijkstra) or when a secondary objective matters.
- Keep `visited`/`parent` keys minimal but sufficient: dropping a needed component makes the search unsound; including irrelevant components explodes the state space.
- Iterate outgoing characters in the challenge's expected order if you want the lexicographically first flag.

## 4. Graphs from traces and disassembly

When the "graph" is control flow or a hidden network:

- **Switch/jump table:** in Ghidra, check the switch cases; in r2, `axj` / `axt` around the dispatch; if table targets are misparsed, dump the table memory and list targets manually.
- **Move/edge functions:** if each function implements one edge (checking a move, returning a next node), parse the disassembly or use r2pipe to extract calls/constants into a `networkx.DiGraph`; then compute the shortest path. The CTFtime write-up #21863 below parses ~1000 move/dead-end snippets into a graph and shortest-paths START → GOAL.
- **Dynamic trace:** log executed basic blocks or function calls in GDB/r2/Frida, build the graph of observed transitions, and annotate edge counts/arguments. Useful for flattening and VM dispatch.
- **Input graph printed by the binary:** some checkers BFS/DFS a graph and expect the input to be a path. You can either extract the graph or patch the start node and read the printed traversal (the "bravetraveler" write-up changes the starting byte in memory from `m` to `{` so the BFS prints the flag component).

## 5. Algorithm cheat sheet

| Problem | Algorithm | Complexity / notes |
|---|---|---|
| Unweighted shortest path / fewest moves | BFS | O(V+E); first time you reach a state is shortest. |
| Weighted shortest path (non-negative) | Dijkstra (`heapq`) | O((V+E) log V); used by `grid_path.py` when digits carry costs. |
| 0/1 weights | 0-1 BFS (`deque`) | O(V+E); push cost-0 to front, cost-1 to back. |
| Heuristic available (e.g., Manhattan + admissible) | A* | Dijkstra + priority `g + h`; good for giant grids. |
| Dependency/ordering constraints | Topological sort | Kahn's algorithm; detect cycles if any. |
| Reachability / components | DFS/BFS | Use iterative DFS in Python for large graphs. |
| Meet-in-the-middle (length ~40, two halves) | Bidirectional BFS / split sets | `O(b^(n/2))` instead of `O(b^n)`. |
| Small state with visited-set requirements | BFS over `(state, mask)` | Up to ~20 flags/states for bitmask. |
| GF(2) toggle/linear system (Lights Out, XOR equations) | Gaussian elimination over GF(2) | Rows as Python ints; pivot per column; free variables if underdetermined. |
| All-pairs shortest paths (small dense graph) | Floyd–Warshall | O(V^3); simple to code. |
| Longest path in DAG | Topological DP | Only for DAGs; NP-hard in general graphs. |

For Lights Out-style checks (toggling cells in a grid), do not BFS the 2^N states; formulate `A x = b (mod 2)` and solve with Gaussian elimination. See the idekCTF "Exposition" write-up below.

## 6. Field notes from write-ups

| Write-up | Trick |
|---|---|
| [BadType (j00ru)](https://ctftime.org/writeup/16652) | A 43×41 maze encoded in OpenType font CharStrings; reverse the movement helpers, solve the 200-move path from (1,0) to (41,40). |
| [Lost in Your Eyes (DiceCTF 2021)](https://luftenshjaltar.info/writeups/dicectf2021/rev/lost_in_your_eyes/) | Disassemble a switch-based bytecode VM, view 70-byte code banks as a 2-D maze, and synthesize a lookup-table VM program that walks the valid path. |
| [maze (chinhnt2k3)](https://ctftime.org/writeup/25421) | 8×8 maze with four direction bits per cell; BFS the 34-move path, which also decrypts the flag. |
| [Escape Master (Leoo)](https://ctftime.org/writeup/33200) | Automate a timed netcat maze with pwntools; parse the ASCII labyrinth into a weighted matrix and return the path before the deadline. |
| [Google CTF 2021 Parking (osogi)](https://hackmd.io/@osogi/parking_writeup) | Treat a sliding-block puzzle as a dependency/state problem; determine which cars must move and read flag bits from the displaced green cars. |
| [bravetraveler (header.ro)](https://header.ro/posts/bravetraveler/) | The binary BFS-prints a character graph; patching the starting byte in GDB to `'{'` prints the flag's connected component instead of rebuilding the graph. |
| [CTFtime writeup 21863](https://ctftime.org/writeup/21863) | Parse ~1000 move/dead-end function snippets into a `networkx.DiGraph`, then shortest-path START to GOAL; offsets map to flag digits. |
| [Exposition, idekCTF 2025](https://lucapalumbo.xyz/writeup/exposition-idekctf/) | Hermes bundle → UI strings → 8×8 Lights Out solved with GF(2) Gaussian elimination → RC4 segment decryption. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Custom VMs and lifting](08-custom-vm.md) · Scripts: [grid_path.py](../scripts/graph/grid_path.py), [fsm_crack.py](../scripts/graph/fsm_crack.py), [fsm_example.json](../templates/fsm_example.json)

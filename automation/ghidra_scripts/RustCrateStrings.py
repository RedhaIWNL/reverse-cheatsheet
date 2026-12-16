# Extracts Rust crate names and versions from Cargo registry source paths
# embedded in compiled binaries (panic messages, debug strings, etc.).
# @category Search
# Tested with Ghidra 11.4.2 (Jython 2.7.x).
#
# Usage from the Ghidra Script Manager: run on an imported Rust program.
# Headless:
#   analyzeHeadless <proj_dir> <proj> -import ./binary -postScript RustCrateStrings.py

import re

CARGO_PATH_RE = re.compile(
    r"\.cargo[/\\]registry[/\\]src[/\\][^/\\]+[/\\]([^/\\]+?)-(\d+\.\d+\.\d+(?:[-+][^/\\]+)?)[/\\]"
)


def extract_crate_paths(program):
    found = []
    for block in program.getMemory().getBlocks():
        if not block.isInitialized() or block.isExecute():
            continue
        try:
            raw = block.getData().readAllBytes()
        except Exception as exc:
            print("Skipping block %s: %s" % (block.getName(), exc))
            continue
        # Jython bytes are signed; map to Latin-1 code points for regex search.
        text = "".join(chr(b & 0xff) for b in raw)
        found.extend(CARGO_PATH_RE.findall(text))
    return found


def main():
    if currentProgram is None:
        print("No current program.")
        return
    pairs = sorted(set(extract_crate_paths(currentProgram)))
    if not pairs:
        print("No Rust crate registry paths found.")
        return
    print("Rust crate paths found (%d):" % len(pairs))
    for crate, version in pairs:
        print("%s-%s" % (crate, version))


main()

#!/usr/bin/env bash
# install.sh - link the rev-automation wrappers into ~/.local/bin and create a
# local config file if one does not already exist.
#
# Usage: automation/install.sh [--force]
#   --force   If a destination in ~/.local/bin already exists and is not our
#             symlink, back it up to <name>.bak.<timestamp> and replace it.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_DIR="$HOME/.config/rev-automation"
CONFIG_FILE="$CONFIG_DIR/config.env"
BIN_DIR="$HOME/.local/bin"
FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--force" ) ]]; then
  echo "usage: $0 [--force]" >&2
  exit 1
fi

mkdir -p "$CONFIG_DIR" "$BIN_DIR"

if [[ ! -f "$CONFIG_FILE" ]]; then
  cp "$SCRIPT_DIR/config.example.env" "$CONFIG_FILE"
  # Point the GDB helper path at this checkout.
  sed -i "s|^GDB_HELPERS_FILE=.*|GDB_HELPERS_FILE=\"$REPO_ROOT/scripts/dynamic/gdb_rev.gdb\"|" "$CONFIG_FILE"
  echo "[+] Created config: $CONFIG_FILE"
else
  echo "[i] Keeping existing config: $CONFIG_FILE"
fi

for cmd in ghidra-auto ghidra-decompile gdb-rev android-lab; do
  src="$SCRIPT_DIR/$cmd"
  dst="$BIN_DIR/$cmd"
  chmod +x "$src"
  if [[ -L "$dst" && "$(readlink -f "$dst" 2>/dev/null || true)" == "$(readlink -f "$src")" ]]; then
    echo "[i] Already linked: $dst -> $src"
    continue
  fi
  if [[ -e "$dst" || -L "$dst" ]]; then
    if [[ "$FORCE" != 1 ]]; then
      echo "[x] $dst already exists and is not a symlink to this repo. Re-run with --force to back it up and replace it." >&2
      exit 1
    fi
    backup="${dst}.bak.$(date +%Y%m%d%H%M%S)"
    mv "$dst" "$backup"
    echo "[!] Backed up existing $dst -> $backup"
  fi
  ln -s "$src" "$dst"
  echo "[+] Linked: $dst -> $src"
done

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "[!] $BIN_DIR is not in your PATH. Add: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

cat <<EOF

Installed commands:
  ghidra-auto       import/analyze/open a binary in Ghidra
  ghidra-decompile  headless export: decompiled.c, functions.txt, strings.txt
  gdb-rev           pwndbg + TUI GDB wrapper with repo helpers
  android-lab       rootable AVD + Burp + system CA + proxy + Frida lab

Config: $CONFIG_FILE
Next:
  ghidra-auto --help
  gdb-rev --help
  android-lab doctor
EOF

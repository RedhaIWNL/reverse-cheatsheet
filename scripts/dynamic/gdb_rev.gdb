# gdb_rev.gdb - small, dependency-free GDB helpers for CTF reversing.
# Usage:  gdb -q ./challenge -x scripts/dynamic/gdb_rev.gdb
# Works with plain GDB (x86-64 userspace); no pwndbg/GEF required.
# For PIE binaries, find the runtime base first:
#   starti  /  info proc mappings  /  b *<base+offset>
# or use pwndbg's `piebase`, `breakrva 0x1234`, `b *$rebase(0x1234)`.

set pagination off
set confirm off
set disassembly-flavor intel
set print pretty on
set disassemble-next-line on

define rev-help
  printf "rev-ctx              registers + next instructions + stack\n"
  printf "rev-stack [N]        dump N stack qwords (default 8)\n"
  printf "rev-dump ADDR LEN FILE   dump memory [ADDR, ADDR+LEN) to FILE\n"
  printf "rev-findbyte ADDR LEN BYTE   search memory for a byte\n"
  printf "rev-write-bp         catch syscall write and print buffer/string\n"
  printf "rev-trace-cmp        break strcmp/memcmp (if imported) and print args\n"
end

define rev-ctx
  printf "\n=== registers ===\n"
  info registers
  printf "\n=== code ===\n"
  x/10i $pc-16
  printf "\n=== stack ===\n"
  x/8gx $rsp
end
document rev-ctx
Registers, nearby instructions, and top of stack. Architecture-neutral.
end

define rev-stack
  set $n = 8
  if $argc >= 1
    set $n = $arg0
  end
  eval "x/%dgx $rsp", $n
end
document rev-stack
Usage: rev-stack [N] -- dump N qwords from RSP.
end

define rev-dump
  if $argc != 3
    printf "usage: rev-dump ADDR LEN FILE\n"
  else
    set $rev_start = $arg0
    set $rev_end = $arg0 + $arg1
    dump binary memory $arg2 $rev_start $rev_end
    printf "dumped %ld bytes from 0x%lx to the requested file\n", $arg1, $arg0
  end
end
document rev-dump
Usage: rev-dump ADDR LEN FILE -- dump a memory range to a file.
end

define rev-findbyte
  if $argc != 3
    printf "usage: rev-findbyte ADDR LEN BYTE\n"
  else
    find /b $arg0, ((char *)$arg0 + $arg1), $arg2
  end
end
document rev-findbyte
Usage: rev-findbyte ADDR LEN BYTE -- search a mapped memory range for one byte.
end

define rev-write-bp
  catch syscall write
  commands
    silent
    printf "[write] fd=%ld buf=0x%lx count=%ld\n", $rdi, $rsi, $rdx
    if $rsi != 0 && $rdx > 0
      x/1s $rsi
    end
    continue
  end
end
document rev-write-bp
Catch write(2) syscalls and print fd, buffer address, count, and C-string preview.
Set a breakpoint at the decision routine first if output is noisy.
end

define rev-trace-cmp
  set breakpoint pending on
  break strcmp
  commands
    silent
    printf "[strcmp] a=\"%s\"  b=\"%s\"\n", $rdi, $rsi
    continue
  end
  break memcmp
  commands
    silent
    printf "[memcmp] a=0x%lx b=0x%lx n=%ld\n", $rdi, $rsi, $rdx
    x/16bx $rdi
    x/16bx $rsi
    continue
  end
end
document rev-trace-cmp
Break strcmp/memcmp, print compared strings/buffers, and continue automatically.
For stripped binaries, break the PLT/GOT entry or use LD_PRELOAD=hook_strcmp.so.
Note: GDB may print an error for whichever symbol is not imported.
end

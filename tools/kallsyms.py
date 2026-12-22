#!/usr/bin/env python3
"""Write the kernel's symbol table into its TABLE (kernel/src/kallsyms.rs)
after linking: no address moves. Idempotent. Usage: kallsyms.py KERNEL"""
import re
import struct
import subprocess
import sys

MAGIC = b"LYNXSYMS"
SIZE = 1 << 20


def main(path):
    out = subprocess.run(["nm", "-n", path], capture_output=True, text=True, check=True).stdout
    table = None
    syms = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        addr, ty, name = int(parts[0], 16), parts[1], parts[2]
        if "TABLE" in name and "kallsyms" in name:
            table = addr
        # Absolute symbols aren't kernel addresses.
        if ty in "aA":
            continue
        # As Linux's cleanup_symbol_name: no .llvm.<hash> suffix.
        name = re.sub(r"\.llvm\.\d+$", "", name)
        syms.append((addr, ty, name.encode()[:255]))
    if table is None:
        sys.exit("kallsyms.py: no kallsyms TABLE symbol")
    blob = MAGIC + struct.pack("<I", len(syms))
    blob += b"".join(struct.pack("<QcB", a, t.encode(), len(n)) + n for a, t, n in syms)
    if len(blob) > SIZE:
        sys.exit(f"kallsyms.py: table needs {len(blob)} bytes, has {SIZE}: raise SIZE")
    blob += bytes(SIZE - len(blob))
    # The table's file offset, from the program headers.
    with open(path, "r+b") as f:
        elf = f.read(64)
        phoff, = struct.unpack_from("<Q", elf, 32)
        phentsize, phnum = struct.unpack_from("<HH", elf, 54)
        off = None
        for i in range(phnum):
            f.seek(phoff + i * phentsize)
            ty, _, poff, vaddr, _, filesz, _, _ = struct.unpack("<IIQQQQQQ", f.read(56))
            if ty == 1 and vaddr <= table and table + SIZE <= vaddr + filesz:
                off = poff + table - vaddr
        if off is None:
            sys.exit("kallsyms.py: TABLE is in no loaded segment")
        f.seek(off)
        if f.read(SIZE) == blob:
            return
        f.seek(off)
        f.write(blob)


if __name__ == "__main__":
    main(sys.argv[1])

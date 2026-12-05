"""Check secret data flow through the shipped x64 tag comparisons using Triton."""
import argparse
import hashlib
import re
import struct
from pathlib import Path

from triton import ARCH, CPUSIZE, Instruction, MemoryAccess, TritonContext


def image(path):
    raw = path.read_bytes()
    pe = struct.unpack_from("<I", raw, 60)[0]
    if raw[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", raw, pe + 4)[0] != 0x8664:
        raise ValueError("require the Windows x64 release PE")
    opt = pe + 24
    base = struct.unpack_from("<Q", raw, opt + 24)[0]
    size = struct.unpack_from("<H", raw, pe + 20)[0]
    count = struct.unpack_from("<H", raw, pe + 6)[0]
    for index in range(count):
        section = opt + size + index * 40
        if raw[section:section + 8].rstrip(b"\0") == b".text":
            rva, length, pos = struct.unpack_from("<III", raw, section + 12)
            return base + rva, raw[pos:pos + length], base, hashlib.sha256(raw).hexdigest()
    raise ValueError("missing code section")


def check(start, code, address, width, different):
    # Only the two fixed-size libsodium leaf comparisons are supported. All
    # input bytes are symbolic. Pointers, stack and return address are public.
    ctx = TritonContext(ARCH.X86_64)
    regs = ctx.registers
    left, right, stack = 0x300000, 0x310000, 0x400008
    for reg, val in [(regs.rcx, left), (regs.rdx, right), (regs.rsp, stack)]:
        ctx.setConcreteRegisterValue(reg, val)
    for where in [left, right]:
        for i in range(width):
            m = MemoryAccess(where + i, CPUSIZE.BYTE)
            ctx.setConcreteMemoryValue(m, int(where == right and i == width - 1 and different))
            ctx.symbolizeMemory(m)
    ctx.setConcreteMemoryValue(MemoryAccess(stack, CPUSIZE.QWORD), 0x500000)
    pc = address
    n = 0
    while n < 256 and address <= pc < address + 1024:
        offset = pc - start
        if not 0 <= offset < len(code):
            raise ValueError("map address outside executable code")
        inst = Instruction(pc, code[offset:offset + 16])
        if ctx.processing(inst):
            raise ValueError(f"unsupported instruction at {pc:#x}")
        n += 1
        for mem, _node in [*inst.getLoadAccess(), *inst.getStoreAccess()]:
            lea = mem.getLeaAst()
            if lea is not None and lea.isSymbolized():
                raise ValueError("tag bytes influence a memory address")
        if ctx.getRegisterAst(regs.rip).isSymbolized():
            raise ValueError("tag bytes influence the instruction pointer")
        if inst.getDisassembly() == "ret":
            result = ctx.getConcreteRegisterValue(regs.eax)
            if result != (0xffffffff if different else 0) or not ctx.getRegisterAst(regs.eax).isSymbolized():
                raise ValueError("return value failed the conformance check")
            return n
        if inst.isControlFlow():
            raise ValueError("conditional or nonlocal control flow in fixed-size comparison")
        pc = ctx.getConcreteRegisterValue(regs.rip)
    raise ValueError("comparison exceeded its leaf instruction budget")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("link_map", type=Path)
    args = parser.parse_args()
    start, code, base, digest = image(args.executable)
    symbols = args.link_map.read_text(encoding="utf-8")
    print("PE SHA-256", digest)
    for width in (16, 32):
        name = f"crypto_verify_{width}"
        entries = set(re.findall(rf"^([\da-fA-F]+)\s+[\da-fA-F]+\s+0\s+{name}\s*$", symbols, re.M))
        if len(entries) != 1:
            raise ValueError(f"missing or ambiguous map entry for {name}")
        address = base + int(entries.pop(), 16)
        equal = check(start, code, address, width, False)
        unequal = check(start, code, address, width, True)
        if equal != unequal:
            raise ValueError("different instruction counts")
        print(f"{name}: {equal} instructions, both tag buffers symbolic, public control flow and addresses")


if __name__ == "__main__":
    main()

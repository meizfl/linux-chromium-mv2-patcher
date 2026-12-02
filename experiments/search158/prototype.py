"""Experimental, exact-build ASCII routing for the Arch 158 app menu."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys
import tempfile

import mv2mods

source, output = map(Path, sys.argv[1:])
raw = source.read_bytes()
if hashlib.sha256(raw).hexdigest() != 'c05bb0e4a7d4c44e97d1012bb3507b8d652470245639704a6b804188af397792':
    raise SystemExit('Expected the original Arch Chromium 158.0.8127.107-1 binary')
image, _ = mv2mods.elf_defaults(raw, mv2mods.read_flags())
table = struct.unpack_from('<Q', image, 32)[0]
count = struct.unpack_from('<H', image, 56)[0]
last = table + (count - 1) * 56
_, _, offset, address, _, _, _, _ = struct.unpack_from('<IIQQQQQQ', image, last)
stub_address = address + len(image) - offset
with tempfile.TemporaryDirectory() as temporary:
    intermediate = Path(temporary) / 'hooks.o'
    binary = intermediate.with_suffix('.bin')
    subprocess.run(['as', '--64', Path(__file__).with_name('hooks.S'), '-o', intermediate], check=True)
    subprocess.run(['objcopy', '-j', '.text', '-O', 'binary', intermediate, binary], check=True)
    stub = bytearray(binary.read_bytes())
    symbols = {
        row[2]: int(row[0], 16)
        for line in subprocess.check_output(['nm', intermediate], text=True).splitlines()
        if len(row := line.split()) == 3
    }
state = None
for i in range(count - 1):
    header = table + i * 56
    kind, flags, _, va, _, _, length, _ = struct.unpack_from('<IIQQQQQQ', image, header)
    if kind == 1 and flags == 6 and va == 0x14535000:
        state = mv2mods.align(va + length, 8)
        if state + 8 > address:
            raise SystemExit('No room for search state')
        struct.pack_into('<Q', image, header + 40, state + 8 - va)
if state is None:
    raise SystemExit('Search state segment not found')
destinations = (
    state, 0x13caead0, 0x9013597, state, state, 0x9012a56,
    state, 0xa54d150, state, 0xd5676d0, 0xd4eda60,
)
for i, target in enumerate(destinations, 1):
    pos = stub.index(struct.pack('<I', 0x11220000 + i))
    trailing = 4 if i in (5, 7) else 0
    struct.pack_into('<i', stub, pos, target - stub_address - pos - 4 - trailing)
for va, symbol, opcode, expected in (
    (0x9013590, 'capture', 0xe9, '488d0539b5'),
    (0x9012a50, 'clear', 0xe9, '554889e541'),
    (0x9139f00, 'close_menu', 0xe9, '554889e548'),
    (0xd4ed4df, 'route', 0xe8, 'e87c050000'),
):
    pos = va - 4096
    if image[pos:pos + 5] != bytes.fromhex(expected):
        raise SystemExit(f'Unexpected hook at {va:#x}')
    image[pos:pos + 5] = bytes([opcode]) + struct.pack('<i', stub_address + symbols[symbol] - va - 5)
image.extend(stub)
struct.pack_into('<QQ', image, last + 32, len(image) - offset, len(image) - offset)
with output.open('xb') as stream:
    stream.write(image)
output.chmod(0o755)

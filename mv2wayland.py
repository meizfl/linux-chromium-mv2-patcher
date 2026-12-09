"""Restore Wayland Vulkan compositing on verified Chromium 161 ELF layouts."""
import mmap
import re
import struct

from mv2ctl import parse_exec_segments

# Wayland::GetPlatformProperties initializes the static properties object and
# the associated guard. Only the supports_vulkan_compositing byte is changed.
def _initializer(branches, stores, initialized, retry):
    guard_branch, return_branch = branches
    return re.compile(
        rb'\x55\x48\x89\xe5'
        rb'\x80\x3d(?P<guard>....)\x00\x74' + guard_branch +
        rb'\x80\x3d(?P<initialized>....)\x00\x75' + return_branch +
        stores +
        rb'\xc7\x05(?P<flags>....)\x01\x00\x00\x01'
        rb'\xc6\x05(?P<supports>....)(?P<value>[\x00\x01])' +
        initialized +
        rb'\x48\x8d\x05(?P<properties>....)\x5d\xc3'
        rb'\x48\x8d\x3d(?P<acquire_guard>....)\xe8....\x85\xc0\x74' + retry,
        re.DOTALL,
    )


_LAYOUTS = (
    # Canary shares an immediate value through AL. Snapshot uses direct stores.
    (_initializer((rb'\x37', rb'\x25'),
                  rb'\xb0\x01\x88\x05(?P<frame>....)\x88\x05(?P<parent>....)',
                  rb'\x88\x05(?P<set_initialized>....)', rb'\xb9'), 0),
    (_initializer((rb'\x38', rb'\x26'),
                  rb'\xc6\x05(?P<frame>....)\x01\xc6\x05(?P<parent>....)\x01',
                  rb'\xc6\x05(?P<set_initialized>....)\x01', rb'\xb8'), 1),
)
_DIRECT_STORES = {'frame', 'parent', 'set_initialized'}

# Relative addresses within the verified PlatformProperties layout. The
# trailing-byte count accounts for memory operands with an immediate value.
_FIELDS = {
    'frame': (0x00, 0), 'supports': (0x0d, 1), 'parent': (0x0f, 0),
    'flags': (0x11, 4), 'guard': (0x18, 1), 'acquire_guard': (0x18, 0),
    'initialized': (0x20, 1), 'set_initialized': (0x20, 0),
}


def eligible(version):
    match = re.fullmatch(r'161\.0\.([0-9]+)\.[0-9]+(?:-[0-9]+(?:\.[0-9]+)*)?', version)
    return bool(match and int(match[1]) >= 8209)


def locate(image):
    if image[:6] != b'\x7fELF\x02\x01' or image[18:20] != b'\x3e\x00':
        raise ValueError('Wayland Vulkan patch requires Linux x86-64 ELF')
    phoff = struct.unpack_from('<Q', image, 32)[0]
    entry_size, count = struct.unpack_from('<HH', image, 54)
    if entry_size != 56 or phoff + count * entry_size > len(image):
        raise ValueError('Invalid ELF program header table')
    writable = []
    for index in range(count):
        kind, flags, _, address, _, _, memory_size, _ = struct.unpack_from(
            '<II6Q', image, phoff + index * entry_size)
        if kind == 1 and flags == 6:
            writable.append((address, address + memory_size))

    sites = []
    for segment in parse_exec_segments(image):
        delta = segment.vaddr - segment.off
        for pattern, immediate in _LAYOUTS:
            for match in pattern.finditer(image, segment.off, segment.off + segment.filesz):
                def destination(name, trailing=0):
                    return match.end(name) + delta + trailing + struct.unpack('<i', match[name])[0]

                properties = destination('properties')
                if not any(start <= properties and properties + 0x21 <= end for start, end in writable):
                    continue
                if all(destination(name, trailing + (immediate if name in _DIRECT_STORES else 0)) == properties + offset
                       for name, (offset, trailing) in _FIELDS.items()):
                    sites.append(match.start('value'))
    if len(sites) != 1:
        raise ValueError(f'Wayland Vulkan: expected one verified properties initializer, found {len(sites)}')
    return sites[0]


def apply(binary):
    with binary.open('r+b') as stream, mmap.mmap(stream.fileno(), 0) as image:
        offset = locate(image)
        if image[offset] == 1:
            return 'already enabled'
        image[offset] = 1
        image.flush()
    return 'enabled'

"""Restore Wayland Vulkan compositing on verified Chromium ELF layouts."""
import mmap
import re
import struct

from mv2ctl import parse_exec_segments

# Candidate discovery is cheap. Instruction decoding below proves the stores and
# the control flow without pinning down their order, lengths or displacements.
_ENTRY = re.compile(rb'\x55\x48\x89\xe5\x80\x3d....\x00', re.DOTALL)
_CMP_ZERO = re.compile(rb'\x80\x3d(....)\x00', re.DOTALL)
_RETURN = re.compile(rb'\x48\x8d\x05(....)\x5d\xc3', re.DOTALL)
_ACQUIRE = re.compile(rb'\x48\x8d\x3d(....)\xe8....\x85\xc0', re.DOTALL)
_STORE = re.compile(rb'(?:(\xc6\x05)(....)(.)|(\xc7\x05)(....)(....)|\x88\x05(....))', re.DOTALL)
# Offsets in OzonePlatform::PlatformProperties plus the adjacent static guard.
_EXPECTED = {0: (1, 1), 0x0f: (1, 1), 0x11: (4, 0x1000001), 0x20: (1, 1)}


def eligible(version):
    match = re.fullmatch(r'([0-9]+)\.([0-9]+)\.([0-9]+)\.[0-9]+(?:-[0-9]+(?:\.[0-9]+)*)?', version)
    return bool(match and tuple(map(int, match.groups())) >= (161, 0, 8209))


def _relative(data, start, end):
    return end + int.from_bytes(data[start:end], 'little', signed=True)


def _branch(data, start, condition):
    if data[start:start + 1] == bytes((0x70 + condition,)):
        return start + 2, _relative(data, start + 1, start + 2)
    if data[start:start + 2] == bytes((0x0f, 0x80 + condition)):
        return start + 6, _relative(data, start + 2, start + 6)
    return start, None


def _memory_target(match, group, trailing=0):
    return match.end(group) + trailing + int.from_bytes(match[group], 'little', signed=True)


def _initializer_site(code, address, writable):
    guard = _CMP_ZERO.match(code, 4)
    check_start, guard_target = _branch(code, guard.end(), 4)
    check = _CMP_ZERO.match(code, check_start)
    if guard_target is None or not check:
        return None
    cursor, return_target = _branch(code, check.end(), 5)
    if return_target is None or not cursor < return_target < guard_target:
        return None

    returned = _RETURN.match(code, return_target)
    acquire = _ACQUIRE.match(code, guard_target)
    if not returned or returned.end() != guard_target or not acquire:
        return None
    _, retry = _branch(code, acquire.end(), 4)
    properties = _memory_target(returned, 1)
    if (retry != check_start or _memory_target(guard, 1, 1) != properties + 0x18
            or _memory_target(acquire, 1) != properties + 0x18
            or _memory_target(check, 1, 1) != properties + 0x20
            or not any(lo <= address + properties and address + properties + 0x21 <= hi
                       for lo, hi in writable)):
        return None

    stores = {}
    supports = None
    al = None
    while cursor < return_target:
        if code[cursor:cursor + 1] == b'\x90':
            cursor += 1
            continue
        if code[cursor:cursor + 1] == b'\xb0' and cursor + 2 <= return_target:
            al = code[cursor + 1]
            cursor += 2
            continue
        store = _STORE.match(code, cursor, return_target)
        if not store:
            return None
        if store[7] is not None:
            field = _memory_target(store, 7) - properties
            width, value = 1, al
        else:
            displacement, immediate = (2, 3) if store[1] else (5, 6)
            width = len(store[immediate])
            field = _memory_target(store, displacement, width) - properties
            value = int.from_bytes(store[immediate], 'little')
            if field == 0x0d and width == 1 and value in (0, 1):
                supports = store.start(immediate)
        if field in stores:
            return None
        stores[field] = (width, value)
        cursor = store.end()
    if supports is not None:
        del stores[0x0d]
        if stores == _EXPECTED:
            return supports
    return None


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
        end = segment.off + segment.filesz
        for match in _ENTRY.finditer(image, segment.off, end):
            start = match.start()
            code = image[start:min(start + 256, end)]
            site = _initializer_site(code, start + delta, writable)
            if site is not None:
                sites.append(start + site)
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

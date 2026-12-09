"""Verified Linux x86-64 app-menu animation profiles."""
import hashlib
import json
from pathlib import Path
import struct

LOTTIE = 'eaadf83f395c46f09c09b51c9f3e7217188fabc39ba7841aecacb28ac6880bd6'
STAR = 'c3582bc3ec3004be9ca64536943f8653cb548a94bb10f1dd5cef3072db5da29b'
RELOAD = '2ac80d235452780bfb959a69b92675be7a3a39076e983128eb2ede3d69c32742'


def animation_profile(data, pack):
    import re
    from mv2ctl import parse_exec_segments, vaddr_of

    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01' or data[18:20] != b'\x3e\x00':
        return None
    segments = parse_exec_segments(data)
    if not segments:
        return None
    entries, _ = read_pack(pack)
    stars = [rid for (rid, lo), (_, hi) in zip(entries, entries[1:])
             if hi - lo == 1149 and digest(pack[lo:hi]) == STAR]
    if len(stars) != 1:
        return None
    resource_id = stars[0] + 1
    if resource_id > 65535:
        return None
    patterns = json.loads((Path(__file__).parent / 'native/menu-animation-patterns.json').read_text())
    matches = []

    for family, specs in patterns.items():
        compiled = {
            name: re.compile(b''.join(b'.' if token == '??' else re.escape(bytes.fromhex(token))
                                      for token in spec['bytes'].split()), re.DOTALL)
            for name, spec in specs.items()
        }

        def find(name):
            return [m.start() for seg in segments for m in
                    compiled[name].finditer(data, seg.off, seg.off + seg.filesz)]

        def resolve(offset, name, index=-1):
            displacement, width, end = specs[name]['rel'][index]
            base = vaddr_of(segments, offset)
            target = base + end + int.from_bytes(
                data[offset + displacement:offset + displacement + width], 'little', signed=True)
            for seg in segments:
                if seg.vaddr <= target < seg.vaddr + seg.filesz:
                    return seg.off + target - seg.vaddr
            return None

        def verifies(name, position):
            return position is not None and any(
                seg.off <= position < seg.off + seg.filesz and
                compiled[name].match(data, position, seg.off + seg.filesz)
                for seg in segments)

        opened = find('open')
        closed = find('close')
        verified_open = []
        verified_close = []
        for off in opened:
            targets = ([entry for entry in find('open_target') if 0 < entry - off < 0x2000]
                       if family == 'snapshot' else [resolve(off, 'open')])
            verified_open.extend((off, target) for target in targets if verifies('open_target', target))
        for off in closed:
            target = resolve(off, 'close')
            if verifies('close_target', target):
                verified_close.append((off, target))
        if len(verified_open) != 1 or len(verified_close) != 1:
            continue
        if abs(verified_open[0][0] - verified_close[0][0]) > 0x2000:
            continue
        players = []
        for caller in find('caller'):
            player = resolve(caller, 'caller')
            if not verifies('player', player):
                continue
            calls = [(0x22334455, vaddr_of(segments, player))]
            if family in ('arch', 'arch-token'):
                # The untagged allocation stub cannot replay a caller that
                # passes an allocation token in the second argument.
                if family == 'arch' and data[caller - 10:caller - 8] == b'\x48\xbe':
                    continue
                alloc = resolve(caller, 'caller', 0)
                cleanup = caller + len(specs['caller']['bytes'].split())
                if not verifies('alloc', alloc) or not verifies('cleanup', cleanup):
                    continue
                free = resolve(cleanup, 'cleanup')
                if not verifies('free', free):
                    continue
                calls += [(0x11223344, vaddr_of(segments, alloc)), (0x33445566, vaddr_of(segments, free))]
                if family == 'arch-token':
                    receiver_size = len(specs['receiver']['bytes'].split())
                    receiver = caller - receiver_size
                    if not (0 < verified_open[0][0] - receiver < 0x2000 and
                            verifies('receiver', receiver)):
                        continue
                    slot_at = specs['receiver']['slot_at']
                    slot = struct.unpack_from('<I', data, receiver + slot_at)[0]
                    if not 0 < slot < 0x1000 or slot % 8:
                        continue
                    token = struct.unpack_from('<Q', data, caller - 8)[0]
                    calls += [(0x12345678, slot), (0x123456789abcdef0, token)]
            else:
                reload_id = struct.unpack_from('<I', data, caller + specs['caller']['resource_at'])[0]
                reload = resource(pack, reload_id)
                if reload_id != resource_id - 4 or not reload or digest(reload) != RELOAD:
                    continue
            if 'color' in specs:
                # The menu button's own neighboring animation proves the
                # receiver field and color ABI independently of the reload button.
                colors = [offset for offset in find('color')
                          if 0 < verified_open[0][0] - offset < 0x1000]
                color = resolve(caller, 'caller', 0)
                if color is None or len(colors) != 1 or resolve(colors[0], 'color') != color:
                    continue
                calls.append((0x55667788, vaddr_of(segments, color)))
            players.append(calls)
        if len(players) == 1:
            hooks = [
                (name, offset, vaddr_of(segments, offset), vaddr_of(segments, target))
                for name, (offset, target) in zip(('open', 'close'), (*verified_open, *verified_close))
            ]
            matches.append((family, resource_id, hooks, players[0]))
    if len(matches) > 1:
        raise ValueError('Ambiguous app-menu animation layout')
    return matches[0] if matches else None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_pack(data):
    if len(data) < 12 or struct.unpack_from('<I', data)[0] != 5:
        raise ValueError('Expected version 5 resources.pak')
    count, aliases = struct.unpack_from('<HH', data, 8)
    alias_start = 12 + (count + 1) * 6
    end = alias_start + aliases * 4
    if end > len(data):
        raise ValueError('Truncated resources.pak index')
    entries = [struct.unpack_from('<HI', data, 12 + i * 6) for i in range(count + 1)]
    offsets = [offset for _, offset in entries]
    ids = [rid for rid, _ in entries[:-1]]
    if offsets != sorted(offsets) or offsets[0] != end or offsets[-1] != len(data) or ids != sorted(set(ids)):
        raise ValueError('Invalid resources.pak index')
    alias_entries = [struct.unpack_from('<HH', data, alias_start + i * 4) for i in range(aliases)]
    alias_ids = [rid for rid, _ in alias_entries]
    if (alias_ids != sorted(set(alias_ids)) or set(ids) & set(alias_ids)
            or any(index >= count for _, index in alias_entries)):
        raise ValueError('Invalid resources.pak aliases')
    return entries, alias_entries


def resource(data, rid):
    entries, _ = read_pack(data)
    for (entry, start), (_, end) in zip(entries, entries[1:]):
        if entry == rid:
            return data[start:end]
    return None


def arch_resources(pack, donor, resource_id):
    existing = resource(pack, resource_id)
    if existing is not None:
        if digest(existing) == LOTTIE:
            return pack
        raise ValueError('The menu animation resource ID is already in use')
    if not donor:
        raise ValueError('--chrome-branding requires --branding-resources with a verified menu animation')
    donor_pack = Path(donor).read_bytes()
    donor_entries, _ = read_pack(donor_pack)
    asset = next((donor_pack[lo:hi] for (_, lo), (_, hi) in zip(donor_entries, donor_entries[1:])
                  if digest(memoryview(donor_pack)[lo:hi]) == LOTTIE), None)
    if asset is None:
        raise ValueError('Donor does not contain the verified menu animation')
    entries, aliases = read_pack(pack)
    if any(rid == resource_id for rid, _ in aliases):
        raise ValueError('The menu animation resource ID aliases another resource')
    index = next((i for i, (rid, _) in enumerate(entries[:-1]) if rid > resource_id), len(entries) - 1)
    start = entries[index][1]
    result = bytearray(pack[:12])
    struct.pack_into('<H', result, 8, len(entries))
    for i, (rid, offset) in enumerate(entries):
        if i == index:
            result += struct.pack('<HI', resource_id, start + 6)
        result += struct.pack('<HI', rid, offset + 6 + (len(asset) if i >= index else 0))
    for rid, i in aliases:
        result += struct.pack('<HH', rid, i + (i >= index))
    return bytes(result) + pack[entries[0][1]:start] + asset + pack[start:]


def add_arch_hooks(image, profile):
    family, resource_id, hooks, calls = profile
    templates = json.loads((Path(__file__).parent / 'native/arch-menu-animation.json').read_text())
    template_id = {'arch': 15615, 'brave': 13614, 'helium': 13614, 'snapshot': 11518, 'arch-token': 15615}[family]
    if family != 'arch':
        templates = templates[family]
    phoff = struct.unpack_from('<Q', image, 32)[0]
    count = struct.unpack_from('<H', image, 56)[0]
    segment = phoff + (count - 1) * 56
    _, _, offset, address, _, _, _, _ = struct.unpack_from('<IIQQQQQQ', image, segment)
    for name, location, entry, continuation in hooks:
        stub = bytearray.fromhex(templates[name])
        immediate = struct.pack('<I', template_id)
        if stub.count(immediate) != 1:
            raise ValueError('Animation template has no unique resource field')
        struct.pack_into('<I', stub, stub.index(immediate), resource_id)
        target = address + len(image) - offset
        for marker, destination in (*calls, (0x44556677, continuation)):
            if marker in (0x12345678, 0x123456789abcdef0):
                size = 4 if marker == 0x12345678 else 8
                i = stub.index(marker.to_bytes(size, 'little'))
                stub[i:i + size] = destination.to_bytes(size, 'little')
                continue
            i = stub.index(struct.pack('<I', marker))
            struct.pack_into('<i', stub, i, destination - target - i - 4)
        image += stub
        image[location:location + 5] = b'\xe9' + struct.pack('<i', target - entry - 5)
    struct.pack_into('<QQ', image, segment + 32, len(image) - offset, len(image) - offset)

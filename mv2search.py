"""Discover and patch the supported SysV Views menu search layout."""
import json
from pathlib import Path
import struct

from mv2mods import align

NATIVE = Path(__file__).parent / 'native'


def discover(data):
    """Match the known SysV Views layout independently of file offsets."""
    import re
    from mv2ctl import parse_exec_segments

    if data[:6] != b'\x7fELF\x02\x01' or data[18:20] != b'\x3e\x00':
        raise ValueError('--fix-search has no verified hook layout for this platform')
    segments = parse_exec_segments(data)
    patterns = json.loads((NATIVE / 'arch-menu-search-patterns.json').read_text())
    compiled = {
        name: re.compile(b''.join(b'.' if token == '??' else re.escape(bytes.fromhex(token))
                                  for token in pattern.split()), re.DOTALL)
        for name, pattern in patterns.items()
    }

    def find(name, near=None, reach=0):
        hits = []
        for segment in segments:
            start = segment.off
            end = start + segment.filesz
            delta = segment.vaddr - start
            if near is not None:
                start = max(start, near - reach - delta)
                end = min(end, near + reach - delta + len(patterns[name].split()))
            hits.extend((hit.start(), hit.start() + delta)
                        for hit in compiled[name].finditer(data, start, end))
        return hits

    def unique(name, near=None, reach=0):
        hits = find(name, near, reach)
        if len(hits) != 1:
            raise ValueError(f'--fix-search: expected one verified {name} site, found {len(hits)}')
        return hits[0]

    def relative(site, field, end, expected=None):
        offset, address = site
        target = address + end + struct.unpack_from('<i', data, offset + field)[0]
        if expected is not None:
            names = (expected,) if isinstance(expected, str) else expected
            for segment in segments:
                if segment.vaddr <= target < segment.vaddr + segment.filesz:
                    start = segment.off + target - segment.vaddr
                    if any(compiled[name].match(data, start, segment.off + segment.filesz)
                           for name in names):
                        break
            else:
                raise ValueError(f'--fix-search: relative destination did not match {expected}')
        return target

    classes = []
    for suffix, clear_lea in (('', 20), ('_rbx', 9)):
        for _, lookup in find('capture_lookup' + suffix):
            constructors = find('capture' + suffix, lookup, 0x2000)
            destructors = find('clear' + suffix, lookup, 0x2000)
            for capture in constructors:
                if suffix and not 0 < lookup - capture[1] < 0x900:
                    continue
                vtable = relative(capture, 3, 7)
                for clear in destructors:
                    if suffix and not 0 < clear[1] - lookup < 0x900:
                        continue
                    if relative(clear, clear_lea + 3, clear_lea + 7) == vtable:
                        classes.append((capture, clear, lookup, suffix))
        if classes:
            break
    if len(classes) != 1:
        raise ValueError(f'--fix-search: expected one search text field class, found {len(classes)}')
    capture, clear, lookup, suffix = classes[0]
    close = unique('close_menu')
    route = unique('route')
    edit = unique('edit')
    focus = unique('allow_focus')
    handled = unique('edit_handled', edit[1], 0x400)[1]
    if not edit[1] < route[1] < handled:
        raise ValueError('--fix-search: inconsistent edit dispatch')
    if unique('focus_resume', focus[1], 6)[1] != focus[1] + 6:
        raise ValueError('--fix-search: inconsistent focus continuation')
    insert = unique('insert')
    model, _ = unique('insert_model', insert[1] + 0x270, 0x80)
    model_field = struct.unpack_from('<I', data, model + 3)[0]
    close_field = struct.unpack_from('<I', data, close[0] + 7)[0]
    destinations = (
        None, relative(capture, 3, 7), capture[1] + 7, None, None, clear[1] + 6,
        None, relative(close, 20, 24, 'close_target'),
        None, insert[1], relative(route, 1, 5, ('route_fallback', 'route_fallback_legacy')),
        None, unique('select')[1], None, unique('delete')[1], handled, edit[1] + 5,
        None, relative(focus, 2, 6, ('focus_rejected', 'focus_rejected_legacy')), focus[1] + 6,
        None, None, lookup,
    )
    sites = {'capture': capture, 'clear': clear, 'close_menu': close, 'route': route,
             'edit': edit, 'allow_focus': focus}
    hooks = {name: (offset, va, data[offset:offset + (6 if name == 'allow_focus' else 5)])
             for name, (offset, va) in sites.items()}
    return hooks, destinations, model_field, close_field, suffix == '_rbx'


def apply_hooks(image, layout, branding_close=None):
    hooks, destinations, model_field, close_field, capture_rbx = layout
    table = struct.unpack_from('<Q', image, 32)[0]
    count = struct.unpack_from('<H', image, 56)[0]
    last = table + (count - 1) * 56
    _, _, offset, address, _, _, _, _ = struct.unpack_from('<IIQQQQQQ', image, last)
    stub_address = address + len(image) - offset
    template = json.loads((NATIVE / 'arch-menu-search.json').read_text())
    stub = bytearray.fromhex(template['code'])
    symbols = template
    if capture_rbx:
        stub[:3] = bytes.fromhex('48 89 1d')  # Save RBX instead of R14 from the constructor.
        clear_push = symbols['clear'] + 24
        stub[clear_push:clear_push + 2] = bytes.fromhex('53 50')  # Replay PUSH RBX; PUSH RAX.
    struct.pack_into('<I', stub, symbols['close_menu'] + 14, close_field)
    model_load = bytes.fromhex('48 8b 87 60 03 00 00')
    if stub.count(model_load) != 2:
        raise ValueError('Unexpected text model loads in search template')
    stub = bytearray(stub.replace(model_load, model_load[:3] + struct.pack('<I', model_field)))
    loads = [(table + i * 56, struct.unpack_from('<IIQQQQQQ', image, table + i * 56))
             for i in range(count - 1)]
    writable = [(header, fields) for header, fields in loads if fields[:2] == (1, 6)]
    if not writable:
        raise ValueError('Search state segment not found')
    header, (_, _, _, va, _, _, length, _) = max(writable, key=lambda row: row[1][3])
    state = align(va + length, 8)
    next_load = min([address, *(fields[3] for _, fields in loads
                                if fields[0] == 1 and fields[3] > va)])
    if state + 8 > next_load:
        raise ValueError('No room for search state')
    struct.pack_into('<Q', image, header + 40, state + 8 - va)
    for i, target in enumerate(destinations, 1):
        if target is None:
            target = state
        pos = stub.index(struct.pack('<I', 0x11220000 + i))
        trailing = 4 if i in (5, 7) else 0
        struct.pack_into('<i', stub, pos, target - stub_address - pos - 4 - trailing)
    if branding_close is not None and branding_close == hooks['close_menu'][0]:
        # Chain to the installed branding close hook with the original this pointer.
        close_off, close_va, _ = hooks['close_menu']
        if image[close_off] != 0xe9:
            raise ValueError('Expected the verified branding close hook')
        target = close_va + 5 + struct.unpack_from('<i', image, close_off + 1)[0]
        start = symbols['close_menu'] + 11
        jump = start + 14
        if stub[jump] != 0xe9:
            raise ValueError('Unexpected search close template')
        stub[start:jump] = b'\x90' * (jump - start)
        struct.pack_into('<i', stub, jump + 1, target - stub_address - jump - 5)
    for symbol, (pos, va, expected) in hooks.items():
        if image[pos:pos + len(expected)] != expected and not (
                symbol == 'close_menu' and pos == branding_close):
            raise ValueError(f'--fix-search: verified {symbol} bytes changed during planning')
        opcode = 0xe8 if symbol == 'route' else 0xe9
        padding = b'\x90' if len(expected) == 6 else b''
        image[pos:pos + len(expected)] = (bytes([opcode]) + struct.pack(
            '<i', stub_address + symbols[symbol] - va - 5) + padding)
    image.extend(stub)
    struct.pack_into('<QQ', image, last + 32, len(image) - offset, len(image) - offset)

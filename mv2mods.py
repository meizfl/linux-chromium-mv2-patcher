"""Optional on-disk browser modifications; runtime defaults are not GN flags."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shlex
import struct
import os
import tempfile

HERE = Path(__file__).resolve().parent
MAGIC = b'\x00MV2MODS-v1\x00'


class ModificationError(ValueError):
    pass


def read_flags(path=None):
    path = Path(path) if path else HERE / 'flag.txt'
    flags = shlex.split(path.read_text(encoding='utf-8-sig'), comments=True, posix=True)
    if not flags:
        raise ModificationError(f'No flags in {path}')
    for flag in flags:
        if (not flag.startswith('--') or flag == '--' or '\x00' in flag
                or any(ord(char) < 32 for char in flag)):
            raise ModificationError(f'Expected --switch or --switch=value: {flag!r}')
    if len(flags) > 512 or sum(len(flag.encode('utf-8')) + 1 for flag in flags) > 32768:
        raise ModificationError('Flags exceed the supported 512-switch / 32 KiB limit')
    return flags


def configuration(optimize=False, chrome_branding=False, flags_file=None, branding_resources=None, fix_search=False):
    flags = read_flags(flags_file) if optimize else []
    config = {'version': 1, 'optimize': bool(optimize), 'chrome_branding': bool(chrome_branding),
              'flags': flags, 'precedence': 'explicit-command-line-wins'}
    if branding_resources:
        config['branding_resources'] = str(Path(branding_resources).resolve())
    if fix_search:
        config.update(fix_search=True, search_revision=7)
    return config


def info(data):
    # The footer is outside loadable code and carries a length-delimited record.
    if len(data) < len(MAGIC) + 4 or bytes(data[-len(MAGIC):]) != MAGIC:
        return None
    length = struct.unpack_from('<I', data, len(data) - len(MAGIC) - 4)[0]
    if length > len(data) - len(MAGIC) - 4:
        raise ModificationError('Invalid embedded modifications footer')
    start = len(data) - len(MAGIC) - 4 - length
    try:
        record = json.loads(bytes(data[start:start + length]))
    except (ValueError, UnicodeDecodeError) as error:
        raise ModificationError('Invalid embedded modifications metadata') from error
    if not isinstance(record, dict) or record.get('image_sha256') != hashlib.sha256(memoryview(data)[:start]).hexdigest():
        raise ModificationError('Embedded modifications integrity check failed')
    return record


def align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def elf_defaults(data, flags):
    """Prepend argv defaults before the original ELF startup consumes argc.

    A bounded private copy preserves the loader's original argument arrays.
    Existing string pointers and auxiliary-vector values are unchanged. All
    registers and flags are restored before the original libc startup runs.
    """
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 62:
        raise ModificationError('Optimization requires a little-endian x86-64 ELF')
    typ = struct.unpack_from('<H', data, 16)[0]
    if typ not in (2, 3):
        raise ModificationError('Unsupported ELF executable type')
    entry, phoff = struct.unpack_from('<QQ', data, 24)
    phsize, phnum = struct.unpack_from('<HH', data, 54)
    if phsize != 56 or not 1 <= phnum < 256 or phoff + phnum * phsize > len(data):
        raise ModificationError('Invalid ELF program header table')
    headers = [list(struct.unpack_from('<IIQQQQQQ', data, phoff + i * phsize)) for i in range(phnum)]
    loads = [header for header in headers if header[0] == 1]
    entry_offset = next((h[2] + entry - h[3] for h in loads
                         if h[1] & 1 and h[3] <= entry < h[3] + h[5]), None)
    if entry_offset is None:
        raise ModificationError('ELF entry is outside executable file-backed segments')
    startup = bytes(data[entry_offset:entry_offset + 32])
    if startup.startswith(bytes.fromhex('f3 0f 1e fa')):
        startup = startup[4:]
    if not startup.startswith(bytes.fromhex('31 ed 49 89 d1 5e 48 89 e2 48 83 e4 f0')):
        raise ModificationError('Unknown ELF startup; refusing to alter the initial argument stack')
    table_size = (phnum + 1) * 56
    offset = align(len(data), 4096)
    address = align(max(h[3] + h[6] for h in loads), 4096)
    code_offset = align(table_size, 16)
    code_va = address + code_offset
    template = json.loads((HERE / 'native' / 'linux-defaults.json').read_text())
    code = bytearray.fromhex(template['code_hex'])
    count = len(flags)
    for key, value in (('allocation_immediate', count * 8 + 15),
                       ('argc_immediate', count), ('count_immediate', count)):
        struct.pack_into('<I', code, template[key], value)
    for key in ('entry_displacement', 'fallback_displacement'):
        position = template[key]
        distance = entry - (code_va + position + 4)
        if not -(1 << 31) <= distance < (1 << 31):
            raise ModificationError('ELF entry is out of relative branch range')
        struct.pack_into('<i', code, position, distance)
    table_start = len(code)
    code += bytes(count * 4)
    for index, flag in enumerate(flags):
        position = table_start + index * 4
        struct.pack_into('<i', code, position, len(code) - position)
        code += flag.encode('utf-8') + b'\0'
    segment_size = code_offset + len(code)
    for header in headers:
        if header[0] == 6:  # Keep AT_PHDR/PT_PHDR consistent with the new table.
            header[2:7] = [offset, address, address, table_size, table_size]
            header[1], header[7] = 4, 8
    headers.append([1, 5, offset, address, address, segment_size, segment_size, 4096])
    table = b''.join(struct.pack('<IIQQQQQQ', *header) for header in headers)
    result = bytearray(data)
    result += bytes(offset - len(result)) + table + bytes(code_offset - len(table)) + code
    struct.pack_into('<QQ', result, 24, code_va, offset)
    struct.pack_into('<H', result, 56, phnum + 1)
    return result, {'format': 'ELF', 'entry_before': hex(entry), 'entry_after': hex(code_va),
                    'maximum_initial_pointer_block_bytes': 65536}


def branding_flags(data, resources, flags, *, arch=False):
    """Enable the existing animation on the verified branded Linux build."""
    if not arch:
        windows = (
            (0xc858200, 0xc858258, 'ae1a28a7824b77fca8e033393a0edbf5f98d2579dbc6f89576923eb56d506f1e'),
            (0xc8588a0, 0xc85893b, '90f3e9a9f277de4f2ecf69f75946b84df679981cac97df5636f8e646a36ee62a'),
        )
        if data[:6] != b'\x7fELF\x02\x01' or any(
                hashlib.sha256(data[lo:hi]).hexdigest() != expected
                for lo, hi, expected in windows):
            raise ModificationError('No verified app-menu animation profile for this binary')
        pack = resources.read_bytes()
        if len(pack) < 12 or struct.unpack_from('<I', pack)[0] != 5:
            raise ModificationError('Expected a version 5 resources.pak')
        count = struct.unpack_from('<H', pack, 8)[0]
        table_end = 12 + (count + 1) * 6
        if table_end > len(pack):
            raise ModificationError('Truncated resources.pak table')
        for index in range(count):
            rid, start = struct.unpack_from('<HI', pack, 12 + index * 6)
            if rid == 11518:
                end = struct.unpack_from('<I', pack, 20 + index * 6)[0]
                if (table_end <= start < end <= len(pack) and
                        hashlib.sha256(pack[start:end]).hexdigest() ==
                        'eaadf83f395c46f09c09b51c9f3e7217188fabc39ba7841aecacb28ac6880bd6'):
                    break
        else:
            raise ModificationError('Matching app-menu Lottie resource is missing')

    flags = list(flags)
    prefix = '--enable-features='
    for index in range(len(flags) - 1, -1, -1):
        if flags[index] == '--enable-features' or flags[index].startswith(prefix):
            value = flags[index].partition('=')[2]
            features = value.split(',') if value else []
            if not any(item.split(':', 1)[0].split('<', 1)[0] == 'ToolbarGlowUp'
                       for item in features):
                features.append('ToolbarGlowUp')
            flags[index] = prefix + ','.join(features)
            return flags
    return [*flags, prefix + 'ToolbarGlowUp']


def verified_base(path, record):
    backup = path.with_name(path.name + '.mv2mods.orig')
    if not backup.is_file():
        raise ModificationError('Changing embedded options requires the matching .mv2mods.orig backup')
    data = backup.read_bytes()
    if hashlib.sha256(data).hexdigest() != record['source_sha256']:
        raise ModificationError('Modifications backup does not match this binary')
    return backup, data


def plan(path, config, resources=None, *, backup_source=None):
    path = Path(path)
    data = path.read_bytes()
    previous = info(data)
    if previous:
        if previous.get('configuration') == config:
            return data, previous, False
        _, data = verified_base(backup_source or path, previous)
    flags = config['flags']
    if config.get('fix_search'):
        import mv2search
        search_layout = mv2search.discover(data)
        flags = list(flags)
        prefix = '--enable-features='
        required = ('AppMenuGlowUp', 'kChroMenuSearch')
        for index in range(len(flags) - 1, -1, -1):
            if flags[index] == '--enable-features' or flags[index].startswith(prefix):
                enabled = flags[index].partition('=')[2].split(',')
                names = {item.split(':', 1)[0].split('<', 1)[0] for item in enabled}
                flags[index] = prefix + ','.join([*(item for item in enabled if item),
                                                 *(name for name in required if name not in names)])
                break
        else:
            flags.append(prefix + ','.join(required))
    arch_branding = False
    if config['chrome_branding']:
        import mv2branding as branding
        resource_path = resources or path.with_name('resources.pak')
        pack = resource_path.read_bytes()
        arch_branding = branding.animation_profile(data, pack)
        if arch_branding:
            branding.arch_resources(pack, config.get('branding_resources'), arch_branding[1])
        flags = branding_flags(data, resource_path, flags, arch=arch_branding)
    if not flags:
        return data, None, False
    try:
        if data[:4] == b'\x7fELF':
            modified, details = elf_defaults(data, flags)
        elif data[:2] == b'MZ':
            modified, details = pe_defaults(data, flags)
        else:
            raise ModificationError('No validated startup-defaults injector for this executable format')
    except (struct.error, OverflowError, StopIteration, UnicodeEncodeError) as error:
        raise ModificationError(f'Unsupported or malformed executable: {error}') from error
    branding_close = None
    if arch_branding:
        branding.add_arch_hooks(modified, arch_branding)
        branding_close = next(offset for name, offset, _, _ in arch_branding[2] if name == 'close')
        details['arch_menu_animation'] = True
        details['animation_profile'] = arch_branding[0]
        details['animation_resource_id'] = arch_branding[1]
    if config.get('fix_search'):
        mv2search.apply_hooks(modified, search_layout, branding_close=branding_close)
        details['search_patch'] = 'views-sysv-search'
    record = {'configuration': config, 'source_sha256': hashlib.sha256(data).hexdigest(),
              'image_sha256': hashlib.sha256(modified).hexdigest(), 'embedded_flags': flags, **details}
    encoded = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
    modified += encoded + struct.pack('<I', len(encoded)) + MAGIC
    return modified, record, True


def apply(path, config, backup=True, resources=None, *, backup_source=None):
    path = Path(path)
    data, record, changed = plan(path, config, resources, backup_source=backup_source)
    if not changed:
        return record
    if backup:
        original = path.with_name(path.name + '.mv2mods.orig')
        if original.exists():
            if hashlib.sha256(original.read_bytes()).hexdigest() != record['source_sha256']:
                raise ModificationError('Existing .mv2mods.orig belongs to another binary; restore it first')
        else:
            import shutil
            shutil.copy2(path, original)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.mods-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        original_stat = path.stat()
        if hasattr(os, 'geteuid'):
            if os.geteuid() == 0:
                os.chown(temporary, original_stat.st_uid, original_stat.st_gid)
            elif (os.geteuid(), os.getegid()) != (original_stat.st_uid, original_stat.st_gid):
                raise ModificationError('Cannot preserve browser file ownership without root')
        os.chmod(temporary, original_stat.st_mode & 0o7777)
        if record.get('arch_menu_animation'):
            import mv2branding as branding
            resource_path = path.with_name('resources.pak')
            if resources and Path(resources) != resource_path and resource_path.exists():
                raise ModificationError('Use an empty output directory for the Arch branding test copy')
            source_pack = Path(resources or resource_path).read_bytes()
            updated_pack = branding.arch_resources(source_pack, config.get('branding_resources'),
                                                  record['animation_resource_id'])
            # Publish the additive resource first so no executable can refer to a missing asset.
            if updated_pack != source_pack or not resource_path.exists():
                fd, resource_tmp = tempfile.mkstemp(prefix='.resources-', dir=resource_path.parent)
                try:
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(updated_pack)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(resource_tmp, 0o644)
                    os.replace(resource_tmp, resource_path)
                finally:
                    Path(resource_tmp).unlink(missing_ok=True)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return record


def pe_defaults(data, flags):
    """Redirect proven GetCommandLineW call sites, preserving the original IAT.

    Defaults precede explicit options after the quoted executable token. Code and
    state use separate RX/RW sections. The added non-leaf function has unwind
    information, and ASLR works through RIP-relative code/RVA tables.
    """
    import capstone
    from capstone import x86_const as x86
    import subprocess
    nt = struct.unpack_from('<I', data, 0x3c)[0]
    if nt + 24 > len(data) or data[nt:nt + 4] != b'PE\0\0':
        raise ModificationError('Invalid PE header')
    machine, count = struct.unpack_from('<HH', data, nt + 4)
    optional_size = struct.unpack_from('<H', data, nt + 20)[0]
    optional = nt + 24
    if machine != 0x8664 or optional_size < 240 or struct.unpack_from('<H', data, optional)[0] != 0x20b:
        raise ModificationError('Optimization requires a PE32+ x86-64 executable')
    section_alignment, file_alignment = struct.unpack_from('<II', data, optional + 32)
    if not (section_alignment >= file_alignment >= 512 and
            not section_alignment & (section_alignment - 1) and not file_alignment & (file_alignment - 1)):
        raise ModificationError('Unsupported PE alignment')
    sections_offset = optional + optional_size
    if sections_offset + count * 40 > len(data):
        raise ModificationError('Truncated PE section table')
    sections = []
    for i in range(count):
        offset = sections_offset + i * 40
        virtual_size, rva, size, raw = struct.unpack_from('<IIII', data, offset + 8)
        characteristics = struct.unpack_from('<I', data, offset + 36)[0]
        if raw + size > len(data):
            raise ModificationError('Truncated PE section')
        sections.append((rva, virtual_size, raw, size, characteristics))
    if not sections or sections_offset + (count + 2) * 40 > min(s[2] for s in sections if s[3]):
        raise ModificationError('PE has no room for two additional section headers')
    def file_offset(rva, size=1):
        for start, _, raw, length, _ in sections:
            if start <= rva and rva + size <= start + length:
                return raw + rva - start
        raise ModificationError(f'PE RVA 0x{rva:X} is not backed by file data')
    def cstring(rva):
        start = file_offset(rva)
        end = data.find(b'\0', start, min(start + 1024, len(data)))
        if end < 0:
            raise ModificationError('Unterminated PE import name')
        return data[start:end]
    imports_rva, imports_size = struct.unpack_from('<II', data, optional + 120)
    iat_slots = set()
    if not imports_rva or not imports_size:
        raise ModificationError('PE has no imports')
    for descriptor in range(0, imports_size - 19, 20):
        original, _, _, name, first = struct.unpack_from('<IIIII', data, file_offset(imports_rva + descriptor, 20))
        if not any((original, name, first)):
            break
        if not original or not first:
            continue
        for index in range(65536):
            item = struct.unpack_from('<Q', data, file_offset(original + index * 8, 8))[0]
            if not item:
                break
            if not item >> 63 and cstring(item + 2) == b'GetCommandLineW':
                iat_slots.add(first + index * 8)
    if len(iat_slots) != 1:
        raise ModificationError('Expected one GetCommandLineW IAT slot')
    iat = next(iter(iat_slots))
    exception_rva, exception_size = struct.unpack_from('<II', data, optional + 136)
    if not exception_rva or exception_size % 12:
        raise ModificationError('Missing or invalid PE runtime function table')
    table_start = file_offset(exception_rva, exception_size)
    runtime_table = bytes(data[table_start:table_start + exception_size])
    functions = [struct.unpack_from('<III', runtime_table, offset) for offset in range(0, len(runtime_table), 12)]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    sites = []
    import re
    import bisect
    starts = [item[0] for item in functions]
    if starts != sorted(starts):
        raise ModificationError('Unsorted PE runtime function table')
    for start, _, raw, size, characteristics in sections:
        if not characteristics & 0x20000000:
            continue
        for match in re.finditer(rb'\xff\x15....', data[raw:raw + size], re.DOTALL):
            offset = raw + match.start()
            rva = start + match.start()
            if rva + 6 + struct.unpack_from('<i', data, offset + 2)[0] != iat:
                continue
            index = bisect.bisect_right(starts, rva) - 1
            if index < 0:
                continue
            begin, end, _ = functions[index]
            if not begin <= rva < end or rva - begin > 1 << 20:
                continue
            begin_offset = file_offset(begin, rva - begin + 6)
            instruction = next((ins for ins in decoder.disasm(
                bytes(data[begin_offset:offset + 6]), begin) if ins.address == rva), None)
            if (instruction is not None and instruction.size == 6 and instruction.mnemonic == 'call' and
                    instruction.operands[0].type == x86.X86_OP_MEM and
                    instruction.operands[0].mem.base == x86.X86_REG_RIP):
                sites.append((offset, rva))
    if not sites:
        raise ModificationError('No GetCommandLineW call has a proven instruction boundary')
    template = json.loads((HERE / 'native' / 'windows-defaults.json').read_text())
    code = bytearray.fromhex(template['code_hex'])
    stub_size = len(code)
    flag_text = subprocess.list2cmdline(flags).encode('utf-16le')
    if len(flag_text) // 2 + 3 >= 32768:
        raise ModificationError('Windows flags exceed the UTF-16 command-line limit')
    code += flag_text + b'\0\0'
    code_rva = align(max(rva + max(vsize, size) for rva, vsize, _, size, _ in sections), section_alignment)
    unwind_offset = align(len(code), 4)
    code += bytes(unwind_offset - len(code))
    code += bytes([1, 19, 8, 0, 19, 0x32, 15, 0xf0, 13, 0xe0,
                   11, 0xd0, 9, 0xc0, 7, 0x70, 6, 0x60, 5, 0x30])
    table_offset = len(code)
    code += runtime_table + struct.pack('<III', code_rva, code_rva + stub_size, code_rva + unwind_offset)
    state_rva = align(code_rva + len(code), section_alignment)
    for key, target in (('iat_displacement', iat), ('state_displacement', state_rva)):
        position = template[key]
        struct.pack_into('<i', code, position, target - code_rva - position - 4)
    struct.pack_into('<I', code, template['length_immediate'], len(flag_text) // 2 + 3)
    result = bytearray(data)
    for offset, rva in sites:
        distance = code_rva - rva - 5
        if not -(1 << 31) <= distance < (1 << 31):
            raise ModificationError('Windows defaults stub is outside call range')
        result[offset:offset + 6] = b'\xe8' + struct.pack('<i', distance) + b'\x90'
    raw_code = align(len(result), file_alignment)
    code_size = align(len(code), file_alignment)
    result += bytes(raw_code - len(result)) + code + bytes(code_size - len(code))
    raw_state = len(result)
    state_size = 8 + 32768 * 2
    state_raw_size = align(state_size, file_alignment)
    result += bytes(state_raw_size)
    for index, (name, rva, vsize, raw, size, characteristics) in enumerate((
            (b'.mv2opt', code_rva, len(code), raw_code, code_size, 0x60000020),
            (b'.mv2arg', state_rva, state_size, raw_state, state_raw_size, 0xc0000040))):
        struct.pack_into('<8sIIIIIIHHI', result, sections_offset + (count + index) * 40,
                         name, vsize, rva, size, raw, 0, 0, 0, 0, characteristics)
    struct.pack_into('<H', result, nt + 6, count + 2)
    struct.pack_into('<I', result, optional + 4, struct.unpack_from('<I', result, optional + 4)[0] + code_size)
    struct.pack_into('<I', result, optional + 8, struct.unpack_from('<I', result, optional + 8)[0] + state_raw_size)
    struct.pack_into('<I', result, optional + 56, align(state_rva + state_size, section_alignment))
    struct.pack_into('<I', result, optional + 64, 0)  # The old image checksum is no longer valid.
    struct.pack_into('<II', result, optional + 136, code_rva + table_offset, len(runtime_table) + 12)
    return result, {'format': 'PE', 'command_line_calls': len(sites), 'code_rva': hex(code_rva),
                    'state_rva': hex(state_rva), 'maximum_command_line_units': 32767}


def cli(argv, backend):
    """Modifier flags can appear before or after an existing mv2ctl command."""
    import argparse
    import shutil
    parser = argparse.ArgumentParser(description='Apply MV2 patches with optional embedded startup defaults and app-menu branding')
    parser.add_argument('--optimize', action=argparse.BooleanOptionalAction, default=None,
                        help='Embed startup defaults from flag.txt (default for apply and test-apply)')
    parser.add_argument('--chrome-branding', action='store_true', help='Enable app-menu animation on verified layouts')
    parser.add_argument('--branding-resources', type=Path, help='Donor resources.pak with the verified menu animation')
    parser.add_argument('--flags-file', type=Path, default=HERE / 'flag.txt')
    parser.add_argument('--fix-search', action='store_true', help='Fix app-menu search on supported Linux Views layouts')
    parser.add_argument('--apply', action='store_true', help='Alias for the apply command')
    parser.add_argument('--branding-only', action='store_true', help='Apply branding and requested defaults independently of MV2')
    parser.add_argument('--output', type=Path)
    parser.add_argument('-y', '--yes', action='store_true')
    parser.add_argument('items', nargs='*')
    args = parser.parse_intermixed_args(argv)
    commands = {'apply', 'test-apply', 'analyze', 'status', 'restore'}
    items = list(args.items)
    command = items.pop(0) if items and items[0] in commands else 'apply'
    if args.apply and command != 'apply':
        parser.error('--apply cannot be combined with another command')
    if args.branding_only:
        if command != 'apply':
            parser.error('--branding-only requires apply')
        args.chrome_branding = True
    if len(items) > 1:
        parser.error('Expected at most one binary path')
    path = Path(backend.patch_target(backend.find_bin(items)))
    if command == 'restore':
        if args.output:
            parser.error('--output is only valid for test-apply')
        backup = path.with_name(path.name + '.mv2mods.orig')
        if not backup.is_file():
            parser.error(f'Modifications backup not found: {backup}')
        current = info(path.read_bytes())
        if not current:
            raise ModificationError('No embedded modifications to restore')
        verified_base(path, current)
        backend.ensure_chromium_stopped(str(path))
        # Atomic replacement uses the same installation helper as the MV2 patcher.
        fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.restore-', dir=path.parent)
        os.close(fd)
        try:
            shutil.copy2(backup, temporary)
            backend.atomic_install(temporary, str(path))
        finally:
            Path(temporary).unlink(missing_ok=True)
        print('Restored pre-modification binary from', backup)
        return
    optimize = args.optimize if args.optimize is not None else command in ('apply', 'test-apply')
    config = configuration(optimize, args.chrome_branding, args.flags_file, args.branding_resources, args.fix_search)
    if not optimize and not args.chrome_branding and not args.fix_search and command in ('apply', 'test-apply'):
        if command == 'test-apply':
            backend.cmd_test_apply(str(path), str(args.output) if args.output else None)
        else:
            backend.cmd_apply(str(path), args.yes)
        return
    data, record, changed = plan(path, config)  # Preflight before applying ANY MV2 writes.
    del data
    if command in ('analyze', 'status'):
        print(json.dumps({'binary': str(path), 'changes_pending': changed, 'modifications': record}, indent=2))
        return
    if command == 'test-apply':
        if args.output:
            output = args.output.resolve()
        else:
            if record and record.get('arch_menu_animation'):
                parser.error('Arch branding test-apply requires --output in a separate directory')
            fd, temporary = tempfile.mkstemp(prefix=path.name + '.mods-test-')
            os.close(fd)
            os.unlink(temporary)
            output = Path(temporary)
        if record and record.get('arch_menu_animation') and output.parent == path.parent:
            parser.error('Arch branding requires a separate directory for its test resources.pak')
        backend.cmd_test_apply(str(path), str(output))
        try:
            apply(output, config, backup=False, resources=path.with_name('resources.pak'),
                  backup_source=path)
        except BaseException:
            output.unlink(missing_ok=True)
            raise
        print('Modified test binary:', output)
        return
    if args.output:
        parser.error('--output is only valid for test-apply')
    backend.ensure_chromium_stopped(str(path))
    if not changed:
        print('Requested modifications already embedded; nothing changed.')
        return
    action = 'Apply branding and requested defaults' if args.branding_only else 'Apply MV2 and requested binary modifications'
    if not args.yes:
        try:
            answer = input(f'{action}? [y/N] ').strip().lower()
        except EOFError:
            answer = ''
        if answer != 'y':
            raise ModificationError('Cancelled; nothing was written')
    if not args.branding_only:
        _, status, _ = backend.analyze(str(path), verbose=False, with_discovery=False)
        if status == 'fail':
            raise ModificationError('MV2 structure mismatch; nothing was written')
        if status != 'patched':
            backend.cmd_apply(str(path), True)
    record = apply(path, config)
    print('Embedded startup defaults:', len(record['embedded_flags']))
    print('Backup:', str(path) + '.mv2mods.orig')
    print(json.dumps(record, indent=2))

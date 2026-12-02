#!/usr/bin/env python3
"""Feature-oriented entry point for arbitrary Chromium executable paths.

Only validated binary transformations are allowed. Presence of strings, API keys
or command-line flags is deliberately not treated as proof of feature support.
"""
import argparse
import gzip
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import tempfile


FEATURES = ('google-sync', 'sync-url', 'gaia-url', 'password-manager', 'autofill', 'mv2')


# Validated on Helium 0.21.1.1 / Chromium 157.0.8103.38, Linux x86-64.
# ApplyPolicySettings writes false to the two credential preferences. Returning
# before its prologue removes only Helium's extra handler, leaving normal policy
# processing intact. Hashing with all known edits normalized recognizes supported
# feature combinations and rejects unrelated changes anywhere in the executable.
NATIVE_OFFSET = 0xB897830
NATIVE_SHA256 = '477b419e27b923715e4a1a33de6a1e93dcec47ae9f9c96fe6394857aaa54618a'
NATIVE_WINDOW = bytes.fromhex(
    '554889e553504889d3488d35502bfaf6ba1a0000004889df31c9e831902201'
    '488d354ad717f7ba1b0000004889df31c94883c4085b5de915902201')
# Both GetSyncServiceURL branches pass a compile-time string_view length to
# GURL. Shortening only the literals would include padded NULs in the URL.
SYNC_EDITS = (
    (0x2D47910, b'https://clients4.9oo91e.qjz9zk/chrome-sync\0',
     b'https://clients4.google.com/chrome-sync\0\0\0\0'),
    (0x2D47940, b'https://clients4.9oo91e.qjz9zk/chrome-sync/dev\0',
     b'https://clients4.google.com/chrome-sync/dev\0\0\0\0'),
    (0xD99B291, struct.pack('<I', 46), struct.pack('<I', 43)),
    (0xD99B29F, struct.pack('<I', 42), struct.pack('<I', 39)),
)
# GaiaUrls default origin and the separate sign-in/pref origin literal. All five
# explicit string_view lengths referencing these two literals are adjusted.
# The remaining reference constructs from a NUL-terminated const char*.
GAIA_EDITS = (
    (0x2A2F660, b'https://accounts.9oo91e.qjz9zk\0',
     b'https://accounts.google.com\0\0\0\0'),
    (0x2C9B6F0, b'https://accounts.9oo91e.qjz9zk\0',
     b'https://accounts.google.com\0\0\0\0'),
    *((offset, struct.pack('<I', 30), struct.pack('<I', 27)) for offset in
      (0x6DCC2F6, 0x6DCC641, 0x6DCEA03, 0xBD031F6, 0xD3CE7C9)),
    # Default sign-in continuation URL. One user returns an optimized heap string
    # copied with SIMD: retain its 32-byte allocation and bounded copies, but
    # correct its length, end pointer and terminator as well as other view users.
    (0x2C9A240, b'https://www.9oo91e.qjz9zk/\0', b'https://www.google.com/\0\0\0\0'),
    *((offset, struct.pack('<I', 26), struct.pack('<I', 23)) for offset in
      (0x69403CA, 0xE2E7892, 0x69E650A)),
    (0x69E651F, b'\x1a', b'\x17'),
    (0x69E6555, b'\x1a', b'\x17'),
)
SETTINGS_ID = 22196
SETTINGS_SHA256 = '17fe548db0773c7631c12b3211a447e04a6cb890a099ea1f019205b4d5f02362'
BACKUP_DIR = '.custompatcher-backup'

# Compiled equivalents of the deleted Linux route definitions, menu link, and
# Polymer visibility condition in remove-autofill.patch. TS-only interface
# declarations do not survive compilation and need no resource edit.
ROUTES = (
    'if(visibility.yourSavedInfo!==false){'
    'r.AUTOFILL=r.BASIC.createSection("/autofill","yourSavedInfo",'
    'loadTimeData.getString("autofillPageTitle"));'
    'r.PAYMENTS=r.AUTOFILL.createChild("/payments");'
    'r.CONTACT_INFO=r.AUTOFILL.createChild("/contactInfo");'
    'r.IDENTITY_DOCS=r.AUTOFILL.createChild("/identityDocs");'
    'r.TRAVEL=r.AUTOFILL.createChild("/travel");'
    'if(loadTimeData.getBoolean("shoppingIntegrationEnabled")){'
    'r.SHOPPING=r.AUTOFILL.createChild("/shopping")}'
    'if(loadTimeData.getBoolean("showSuggestionsFromGeminiSettings")){'
    'r.SUGGESTIONS_FROM_GEMINI=r.AUTOFILL.createChild("/enhancedAutofill")}}')
ROUTE_ANCHOR = 'r.FONTS=r.APPEARANCE.createChild("/fonts")}if(visibility.privacy!==false)'
MENU_ANCHOR = '        <a role="menuitem" id="privacy" href="/privacy"'
MENU = '''        <a role="menuitem" id="autofill" href="/autofill"
            @click="${this.onAutofillClick_}"
            class="cr-nav-menu-item"
            ?hidden="${this.shouldHideMenuItem_(this.pageVisibility_?.yourSavedInfo)}">
          <cr-icon icon="settings:password-manager"></cr-icon>
          <span class="menu-label">$i18n{autofillPageTitle}</span>
          <cr-ripple></cr-ripple>
        </a>
'''
HIDDEN_SECTION = ('<template is="dom-if" if="[[false]]">\n'
                  '    <div slot="view" id="yourSavedInfo">')
VISIBLE_SECTION = HIDDEN_SECTION.replace('[[false]]', '[[showPage_(pageVisibility_.yourSavedInfo)]]')
JS_EDITS = ((ROUTE_ANCHOR, ROUTE_ANCHOR.replace('if(visibility.privacy', ROUTES + 'if(visibility.privacy')),
            (MENU_ANCHOR, MENU + MENU_ANCHOR), (HIDDEN_SECTION, VISIBLE_SECTION))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def binary_edits():
    return {'password-manager': ((NATIVE_OFFSET, NATIVE_WINDOW[:1], b'\xc3'),),
            'sync-url': SYNC_EDITS, 'gaia-url': GAIA_EDITS}


def binary_states(path):
    with open(path, 'rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if len(data) <= NATIVE_OFFSET + len(NATIVE_WINDOW):
            raise ValueError('Not the validated Helium executable.')
        window = data[NATIVE_OFFSET:NATIVE_OFFSET + len(NATIVE_WINDOW)]
        if window[0] not in (0x55, 0xC3) or window[1:] != NATIVE_WINDOW[1:]:
            raise ValueError('Helium credential policy handler does not match the validated profile.')
        edits = []
        states = {}
        for feature, changes in binary_edits().items():
            values = set()
            for offset, old, new in changes:
                if len(old) != len(new):
                    raise ValueError('Binary patch must preserve file size')
                actual = data[offset:offset + len(old)]
                if actual not in (old, new):
                    raise ValueError('Unrecognized binary bytes for ' + feature)
                values.add('original' if actual == old else 'patched')
                edits.append((offset, old, new))
            if values:
                states[feature] = values.pop() if len(values) == 1 else 'mixed'
        hasher = hashlib.sha256()
        with memoryview(data) as view:
            cursor = 0
            for offset, old, _ in sorted(edits):
                if offset < cursor:
                    raise ValueError('Overlapping binary patches')
                hasher.update(view[cursor:offset])
                hasher.update(old)
                cursor = offset + len(old)
            hasher.update(view[cursor:])
        if hasher.hexdigest() != NATIVE_SHA256:
            raise ValueError('Executable fingerprint differs from validated Helium 0.21.1.1.')
        return states


def native_state(path):
    return binary_states(path)['password-manager']


def read_pack(data):
    """Validate Chromium DataPack v5 index, alias table, and payload bounds."""
    if len(data) < 18:
        raise ValueError('Truncated resources.pak')
    version, encoding, count, alias_count = struct.unpack_from('<IBxxxHH', data)
    if version != 5 or encoding not in (0, 1, 2) or not count:
        raise ValueError('Unsupported resources.pak header')
    table_end = 12 + (count + 1) * 6 + alias_count * 4
    if table_end > len(data):
        raise ValueError('Truncated DataPack index')
    entries = [struct.unpack_from('<HI', data, 12 + i * 6) for i in range(count + 1)]
    ids = [rid for rid, _ in entries[:-1]]
    offsets = [off for _, off in entries]
    if ids != sorted(set(ids)) or entries[-1][0] != 0:
        raise ValueError('Invalid DataPack resource IDs')
    if offsets[0] < table_end or offsets != sorted(offsets) or offsets[-1] != len(data):
        raise ValueError('Invalid DataPack resource bounds')
    alias_ids = []
    for i in range(alias_count):
        rid, target = struct.unpack_from('<HH', data, 12 + (count + 1) * 6 + i * 4)
        if target >= count or rid in ids:
            raise ValueError('Invalid DataPack alias')
        alias_ids.append(rid)
    if alias_ids != sorted(set(alias_ids)):
        raise ValueError('Invalid DataPack alias IDs')
    return entries


def rewrite_settings(script):
    """Recognize complete original/patched JS; refuse partial or foreign edits."""
    if digest(script) == SETTINGS_SHA256:
        text = script.decode('utf-8')
        for old, new in JS_EDITS:
            if text.count(old) != 1:
                raise ValueError('Settings resource anchor is missing or ambiguous')
            text = text.replace(old, new)
        return 'original', text.encode('utf-8')
    text = script.decode('utf-8')
    for old, new in reversed(JS_EDITS):
        if text.count(new) != 1:
            raise ValueError('Settings bundle does not match the validated profile')
        text = text.replace(new, old)
    if digest(text.encode('utf-8')) != SETTINGS_SHA256:
        raise ValueError('Settings bundle fingerprint differs from validated Helium')
    return 'patched', script


def patch_resources(data):
    entries = read_pack(data)
    indexes = [i for i, (rid, _) in enumerate(entries[:-1]) if rid == SETTINGS_ID]
    if len(indexes) != 1:
        raise ValueError('Validated settings resource is missing')
    index = indexes[0]
    start, end = entries[index][1], entries[index + 1][1]
    payload = data[start:end]
    if not payload.startswith(b'\x1f\x8b'):
        raise ValueError('Validated settings resource must be gzip-compressed')
    # Bound decompression before hashing untrusted input.
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        script = stream.read(8_000_001)
    if len(script) > 8_000_000:
        raise ValueError('Settings resource exceeds size limit')
    state, rewritten = rewrite_settings(script)
    if state == 'patched':
        return state, data
    compressed = gzip.compress(rewritten, mtime=0)
    delta = len(compressed) - len(payload)
    result = bytearray(data[:start] + compressed + data[end:])
    for i in range(index + 1, len(entries)):
        struct.pack_into('<I', result, 12 + i * 6 + 2, entries[i][1] + delta)
    read_pack(result)
    return state, bytes(result)


def inspect_local(path):
    features = {}
    for name in ('password-manager', 'sync-url', 'gaia-url', 'autofill'):
        try:
            if name == 'password-manager':
                state = native_state(path)
                reason = 'Validated Helium credential-policy handler; ordinary policies remain effective.'
            elif name == 'sync-url':
                state = binary_states(path).get(name, 'unsupported')
                reason = ('Restore both clients4.google.com Sync URLs and their string_view lengths; '
                          'this does not enable sign-in, GAIA, or GCM.')
            elif name == 'gaia-url':
                state = binary_states(path).get(name, 'unsupported')
                reason = ('Restore accounts.google.com as the GAIA/sign-in origin and '
                          'adjust all explicit lengths; GAIA token transport remains unsupported.')
            else:
                resource = Path(path).parent / 'resources.pak'
                state, _ = patch_resources(resource.read_bytes())
                reason = 'Validated Helium settings menu, routes, and autofill section.'
        except (OSError, ValueError, EOFError, struct.error) as exc:
            state, reason = 'unsupported', str(exc)
        features[name] = {'state': state, 'reason': reason}
    return features


def file_hash(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            hasher.update(block)
    return hasher.hexdigest()


def record_hashes(record):
    return {record['original'], record['patched'], *record.get('previous', [])}


def load_backup(root):
    """Accept only our two local filenames; never trust paths in a manifest."""
    manifest_path = root / 'manifest.json'
    if root.is_symlink() or manifest_path.is_symlink():
        raise ValueError('Symlink in custom patch backup')
    manifest = json.loads(manifest_path.read_text())
    if manifest.get('version') != 1 or not isinstance(manifest.get('files'), dict):
        raise ValueError('Invalid custom patch backup manifest')
    for name, record in manifest['files'].items():
        if name not in (manifest.get('binary'), 'resources.pak') or Path(name).name != name:
            raise ValueError('Invalid backup filename')
        saved = root / name
        if saved.is_symlink() or file_hash(saved) != record['original']:
            raise ValueError('Custom patch backup has changed: ' + name)
        if not isinstance(record.get('previous', []), list) or any(
                not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value)
                for value in record_hashes(record)):
            raise ValueError('Invalid backup fingerprint')
    return manifest


def install_custom(path, features, backend):
    """Stage/verify both files, retain originals, and roll back failed installs.

    The manifest is saved before replacement, so restore also recovers an
    interrupted two-file transaction. Each individual replacement is atomic.
    """
    path = Path(path)
    home = path.parent
    if path.name == 'resources.pak':
        raise ValueError('Expected a browser executable')
    targets = []
    native = [name for name in features if name in binary_edits()]
    if native:
        states = binary_states(path)
        if any(states.get(name) not in ('original', 'patched') for name in native):
            raise ValueError('Incomplete or unsupported native feature patch')
        if any(states[name] == 'original' for name in native):
            targets.append(path)
    resource = home / 'resources.pak'
    if 'autofill' in features and patch_resources(resource.read_bytes())[0] == 'original':
        targets.append(resource)
    if not targets:
        print('Selected features already patched. No changes made.')
        return
    backend.ensure_chromium_stopped(str(path))
    root = home / BACKUP_DIR
    if root.exists() or root.is_symlink():
        manifest = load_backup(root)
        if manifest.get('binary') != path.name:
            raise ValueError('Backup belongs to a different executable')
    else:
        manifest = {'version': 1, 'binary': path.name, 'files': {}}
    # Validate every existing record before changing any backup or browser file.
    for name, record in manifest['files'].items():
        if file_hash(home / name) not in record_hashes(record):
            raise ValueError('Installed file changed since custom patch: ' + name)
    with tempfile.TemporaryDirectory(prefix='.custompatcher-stage-', dir=home) as work:
        work = Path(work)
        (work / 'rollback').mkdir()
        before = {}
        for target in targets:
            if target.is_symlink() or not target.is_file():
                raise ValueError('Refusing a symlink/non-regular patch target: ' + str(target))
            original = file_hash(target)
            shutil.copy2(target, work / target.name)
            staged = work / target.name
            if file_hash(staged) != original:
                raise ValueError('Source changed while making the staging copy')
            before[target.name] = original
            shutil.copy2(staged, work / 'rollback' / target.name)
            if target == path:
                with staged.open('r+b') as stream:
                    for name in native:
                        for offset, old, new in binary_edits()[name]:
                            stream.seek(offset)
                            if stream.read(len(old)) not in (old, new):
                                raise ValueError('Native bytes changed during staging')
                            stream.seek(offset)
                            stream.write(new)
                if any(binary_states(staged)[name] != 'patched' for name in native):
                    raise ValueError('Native patch self-check failed')
            else:
                _, data = patch_resources(staged.read_bytes())
                staged.write_bytes(data)
                if patch_resources(staged.read_bytes())[0] != 'patched':
                    raise ValueError('Resource patch self-check failed')
            patched = file_hash(staged)
            previous = manifest['files'].get(target.name)
            if previous and original not in record_hashes(previous):
                raise ValueError('Existing backup does not match planned patch')
            baseline = previous['original'] if previous else original
            record = {'original': baseline, 'patched': patched}
            earlier = (record_hashes(previous) if previous else set()) - {baseline, patched}
            if earlier:
                record['previous'] = sorted(earlier)
            manifest['files'][target.name] = record
        backend.ensure_chromium_stopped(str(path))
        root.mkdir(mode=0o700, exist_ok=True)
        for target in targets:
            saved = root / target.name
            if saved.is_symlink():
                raise ValueError('Symlink in custom patch backup')
            if not saved.exists():
                shutil.copy2(target, saved)
            if saved.is_symlink() or file_hash(saved) != manifest['files'][target.name]['original']:
                raise ValueError('Original backup verification failed')
        # Flush backup files before publishing a recoverable transaction record.
        for name in manifest['files']:
            with (root / name).open('rb') as stream:
                os.fsync(stream.fileno())
        temp_manifest = work / 'manifest.json'
        temp_manifest.write_text(json.dumps(manifest, indent=2) + '\n')
        with temp_manifest.open('rb') as stream:
            os.fsync(stream.fileno())
        os.replace(temp_manifest, root / 'manifest.json')
        for directory in (root, home):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        installed = []
        try:
            for target in targets:
                if file_hash(target) != before[target.name]:
                    raise ValueError('Source changed during patching: ' + str(target))
                # Track before replacing: atomic_install can fail during fsync
                # after the replacement itself has already succeeded.
                installed.append(target)
                backend.atomic_install(str(work / target.name), str(target))
                if file_hash(target) != manifest['files'][target.name]['patched']:
                    raise ValueError('Installed patch verification failed')
        except BaseException:
            for target in reversed(installed):
                rollback = work / target.name
                shutil.copy2(work / 'rollback' / target.name, rollback)
                backend.atomic_install(str(rollback), str(target))
            raise
    print('Patched:', ', '.join(target.name for target in targets))
    print('Restore: python3 custompatcher.py restore ' + shlex.quote(str(path)))


def restore_custom(path, backend):
    path = Path(path)
    root = path.parent / BACKUP_DIR
    manifest = load_backup(root)
    if manifest.get('binary') != path.name:
        raise ValueError('Backup belongs to a different executable')
    backend.ensure_chromium_stopped(str(path))
    for name, record in manifest['files'].items():
        target = path.parent / name
        if target.is_symlink() or file_hash(target) not in record_hashes(record):
            raise ValueError('Installed file no longer matches backup version: ' + name)
    with tempfile.TemporaryDirectory(prefix='.custompatcher-restore-', dir=path.parent) as work:
        for name, record in manifest['files'].items():
            target = path.parent / name
            staged = Path(work) / name
            shutil.copy2(root / name, staged)
            backend.atomic_install(str(staged), str(target))
            if file_hash(target) != record['original']:
                raise ValueError('Restore verification failed: ' + name)
    print('Restored custom patches; verified backups retained:', root)


def test_custom(path, output, features, backend):
    if not output:
        raise ValueError('Custom test-apply requires --output DIRECTORY for a complete browser copy')
    source = Path(path).parent
    destination = Path(output).absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError('Output already exists; refusing to overwrite')
    if destination.resolve().is_relative_to(source.resolve()):
        raise ValueError('Output directory cannot be inside the source browser directory')
    backend.ensure_chromium_stopped(path)
    # Copy the runtime assets as well as the executable. Patching only an isolated
    # ELF copy would silently load the original resources.pak or fail to start.
    shutil.copytree(source, destination, symlinks=True,
                    ignore=shutil.ignore_patterns(BACKUP_DIR, '.custompatcher-stage-*'))
    try:
        install_custom(str(destination / Path(path).name), features, backend)
    except BaseException:
        shutil.rmtree(destination)
        raise
    print('Verified browser copy:', destination / Path(path).name)
    print('Source installation was not modified.')


def inspect(path, backend):
    backend.check_size(path)
    _, state, _ = backend.analyze(path, verbose=False, with_discovery=False)
    local = inspect_local(path)
    return {
        'binary': path,
        'features': {
            'google-sync': {
                'state': 'unsupported',
                'reason': 'No validated Google Sync binary payload. The Helium patches remove '
                          'GAIA request and GCM startup/check-in implementations, not just gates. '
                          'Account-state checks and endpoint configuration also need restoration; '
                          'OAuth environment variables alone do not restore this behavior.',
            },
            **local,
            'mv2': {
                'state': state,
                'reason': ('Validated MV2 binary profile.' if state in ('original', 'patched')
                           else 'Needs a complete validated MV2 profile for this exact build.'),
            },
        },
    }


def main(argv=None, backend=None):
    if backend is None:
        import mv2ctl as backend
    parser = argparse.ArgumentParser(
        prog='custompatcher.py',
        description='Inspect or patch selected features of a Chromium executable. '
                    'Unknown builds and unsupported features are refused before writing.')
    parser.add_argument('action', choices=('analyze', 'test-apply', 'apply', 'restore'))
    parser.add_argument('binary', help='Path to the real browser executable, not a shell wrapper')
    parser.add_argument('--features', nargs='+', choices=FEATURES, default=list(FEATURES))
    parser.add_argument('--json', action='store_true', help='Machine-readable analysis')
    parser.add_argument('--output', help='Custom test-apply: new browser directory; MV2 only: executable file')
    parser.add_argument('-y', '--yes', action='store_true')
    args = parser.parse_args(argv)
    if args.json and args.action != 'analyze':
        parser.error('--json is only supported for analyze')
    if args.output and args.action != 'test-apply':
        parser.error('--output is only supported for test-apply')
    path = os.path.realpath(args.binary)
    if args.action == 'restore':
        restore_custom(path, backend)
        return
    report = inspect(path, backend)
    selected = list(dict.fromkeys(args.features))
    report['features'] = {key: report['features'][key] for key in selected}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print('Binary:', path)
        for name, feature in report['features'].items():
            print(f"{name}: {feature['state']} — {feature['reason']}")
    if args.action == 'analyze':
        return
    blocked = [name for name, feature in report['features'].items()
               if feature['state'] not in ('original', 'patched')]
    if blocked:
        raise SystemExit('ABORTED: unsupported requested features: ' + ', '.join(blocked)
                         + '. Nothing was written. Use --features to select only supported features.')
    custom = [name for name in selected if name in (*binary_edits(), 'autofill')]
    if custom and 'mv2' in selected:
        raise SystemExit('Apply custom features and MV2 separately; no combined profile is validated.')
    if custom:
        if args.action == 'test-apply':
            test_custom(path, args.output, custom, backend)
        else:
            if not args.yes and input('Patch selected custom features? [y/N] ').strip().lower() != 'y':
                raise SystemExit('Cancelled.')
            install_custom(path, custom, backend)
    elif args.action == 'test-apply':
        backend.cmd_test_apply(path, args.output)
    elif report['features']['mv2']['state'] == 'patched':
        print('Already patched. No changes made.')
    else:
        backend.cmd_apply(path, args.yes)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, EOFError, struct.error) as exc:
        raise SystemExit('ABORTED: ' + str(exc)) from exc

"""Reproducible bundling of the official uBlock Origin Chromium release."""
import hashlib
import io
import json
import struct
import zipfile

VERSION = '1.77.4'
URL = f'https://github.com/gorhill/uBlock/releases/download/{VERSION}/uBlock0_{VERSION}.chromium.crx'
SHA256 = 'a61935b3d43bb6cae673aadb1f3ed25a26b6dcfa2b875d7b2fc97d8dafe2c807'
EXTENSION_ID = 'fkgkibajhfbepljeaefdnfnegdcjomkh'
UPDATE_URL = 'https://cdn.jsdelivr.net/gh/gorhill/uBlock@master/dist/chromium/update.xml'
POLICY_DIRECTORY = 'etc/chromium/policies/managed'
POLICY_NAME = '90-mv2-ublock-origin.json'
POLICY_FILE = f'{POLICY_DIRECTORY}/{POLICY_NAME}'
# Public key of the pinned, upstream-signed CRX. Chromium derives the same
# extension ID when loading the unpacked files from a new install/cache path.
PUBLIC_KEY = (
    'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsgdkJHEX8xHAytYy3Rihqn5FoU/cbPKhoorkCCsgF8'
    'HR2y2OSWGM1Ojrmnr0ebgM9WA1pl1hr1CmOH7DjgQVKRhzBjK7/Zb6RVJNPVGEQvV9CdCUwOTKsu1qQGRbjm9Z'
    '/DkYxgu6B2sLo0ZpQ/IBsmBvs+FGR4CqrWra8GZPwn7n3FibeoxcArWiAx85N2Oyiaef2Geytoog4hS+I5Fs3'
    'ymKkEeTYM3tzeC0U5nZ010LCnlQe0cQ3UDOro8VzLosuhaxAsrPFErIOfIUfvV3sNhQJrySqgii9Xv6RWT8TI'
    '3pHL1yjevKKTxNb2VbPlTOi5MyzPowWV8hHJEOkwq2dQIDAQAB'
)
RELEASE = {'version': VERSION, 'url': URL, 'sha256': SHA256, 'extension_id': EXTENSION_ID}

# The directory is relative to the browser so that a portable cache can move.
EXTENSION_DIR = 'bundled-extensions/ublock-origin'
LAUNCH_ARGUMENT = f'''
ublock_managed=0
for policy in /{POLICY_DIRECTORY}/90-mv2-ublock-origin*.json; do
    if [ -r "$policy" ]; then
        ublock_managed=1
        break
    fi
done
if [ "${{MV2_DISABLE_BUNDLED_UBLOCK:-0}}" != 1 ] && [ "$ublock_managed" = 0 ]; then
    ublock_dir="$CHROMIUM_HOME/{EXTENSION_DIR}"
    case "$ublock_dir" in
        *,*) printf '%s\\n' 'Cannot load bundled uBlock Origin from a path containing a comma.' >&2; exit 1 ;;
    esac
    if [ ! -r "$ublock_dir/manifest.json" ]; then
        printf '%s\\n' 'Bundled uBlock Origin is missing. Reinstall this Chromium package.' >&2
        exit 1
    fi
    ublock_load=1
    for argument do
        case "$argument" in
            --) break ;;
            --load-extension|--load-extension=*|--disable-extensions|--disable-extensions=*)
                ublock_load=0
                break ;;
        esac
    done
    if [ "$ublock_load" = 1 ]; then
        set -- "--load-extension=$ublock_dir" "$@"
    fi
fi
'''


def verify(data):
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError(f'uBlock Origin {VERSION} CRX SHA-256 mismatch')


def install(data, browser):
    import mv2build as b

    verify(data)
    if data[:8] != b'Cr24\x03\x00\x00\x00':
        raise ValueError('Expected the pinned uBlock Origin CRX3 package')
    offset = 12 + struct.unpack_from('<I', data, 8)[0]
    with zipfile.ZipFile(io.BytesIO(data[offset:])) as archive:
        manifest = json.loads(archive.read('manifest.json'))
        if (manifest.get('manifest_version'), manifest.get('version')) != (2, VERSION):
            raise ValueError('Unexpected uBlock Origin manifest')
        if manifest.get('key', PUBLIC_KEY) != PUBLIC_KEY:
            raise ValueError('Unexpected uBlock Origin manifest key')
    destination = browser / EXTENSION_DIR
    destination.mkdir(parents=True)
    b.extract_zip(io.BytesIO(data[offset:]), destination)
    manifest['key'] = PUBLIC_KEY
    (destination / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False) + '\n')


def write_policy(path, *, windows=False):
    settings = {EXTENSION_ID: {
        'installation_mode': 'force_installed',
        'update_url': UPDATE_URL,
        'override_update_url': True,
    }}
    policy = settings if windows else {'ExtensionSettings': settings}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as stream:
        json.dump(policy, stream, indent=2)
        stream.write('\n')


def download():
    import mv2build as b

    data = b.metadata(URL)
    verify(data)
    return data


def package_policy(root, binary, target):
    if target in ('chromium-arch', 'chromium-arch-ublock'):
        write_policy(root / POLICY_FILE)
    elif 'win64' in target:
        write_policy(root / 'ublock-origin-extension-settings.json', windows=True)
    else:
        write_policy(root / POLICY_NAME)
    if target in ('chromium-arch', 'chromium-arch-ublock', 'chromium-snapshot-linux'):
        install(download(), binary.parent)
        if target == 'chromium-snapshot-linux':
            return install_launcher(binary)
    return binary


def install_launcher(binary):
    upstream = binary.with_name(binary.name + '-mv2-browser')
    if binary.is_symlink() or not binary.is_file() or upstream.exists() or upstream.is_symlink():
        raise ValueError(f'Unexpected Chromium launcher layout: {binary}')
    binary.rename(upstream)
    home = 'CHROMIUM_HOME=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || exit 1\n'
    command = f'exec "$CHROMIUM_HOME/{upstream.name}"'
    binary.write_text('#!/bin/sh\n' + home + LAUNCH_ARGUMENT + command + ' "$@"\n')
    binary.chmod(0o755)
    return upstream

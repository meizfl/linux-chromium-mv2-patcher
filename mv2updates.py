"""Find published Windows browser archives in this project's GitHub Releases."""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request

REPOSITORY = 'meizfl/linux-chromium-mv2-patcher'
RELEASES = f'https://api.github.com/repos/{REPOSITORY}/releases?per_page=30'
CHANNELS = ('stable', 'beta', 'dev', 'canary')
VERSION = r'[0-9]+(?:\.[0-9]+){3}'


def version_key(version):
    if not re.fullmatch(VERSION, version):
        raise ValueError(f'Invalid browser version: {version}')
    return tuple(map(int, version.split('.')))


def fetch(url, limit):
    request = urllib.request.Request(url, headers={
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'mv2-windows-release-check',
    })
    with urllib.request.urlopen(request, timeout=20) as response:
        if not response.url.startswith('https://'):
            raise ValueError('Refusing an insecure release redirect')
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('GitHub response exceeds the expected size')
    return data


def asset_url(asset, tag):
    from urllib.parse import quote
    root = f'https://github.com/{REPOSITORY}/releases/download/{quote(tag, safe="")}/'
    url = root + quote(asset['name'], safe='')
    if asset.get('browser_download_url') != url:
        raise ValueError('Unexpected GitHub release asset URL')
    return url


def find_release(channel, testing=False, optimize=True):
    suffix = ('-testing' if testing else '') + ('-opt' if optimize else '')
    pattern = re.compile(rf'chrome-win64-({VERSION})-{channel}{suffix}\.tar\.zst')
    releases = json.loads(fetch(RELEASES, 8 << 20))
    if not isinstance(releases, list):
        raise ValueError('Unexpected GitHub release response')
    candidates = []
    for release in releases:
        if release.get('draft') or release.get('prerelease'):
            continue
        assets = {asset['name']: asset for asset in release.get('assets', ())}
        for name, asset in assets.items():
            match = pattern.fullmatch(name)
            if match and name + '.json' in assets:
                candidates.append((version_key(match[1]), release, asset, assets[name + '.json']))
    if not candidates:
        raise ValueError('No matching Windows archive found in recent published releases')
    _, release, asset, sidecar = max(candidates, key=lambda candidate: candidate[0])
    tag = release['tag_name']
    url = asset_url(asset, tag)
    metadata = json.loads(fetch(asset_url(sidecar, tag), 64 << 10))
    checksum = metadata.get('archive_sha256', '')
    expected_target = f'chrome-{"testing-" if testing else ""}win64-{channel}'
    version = pattern.fullmatch(asset['name'])[1]
    if (metadata.get('patch_status') != 'patched'
            or metadata.get('release', {}).get('target') != expected_target
            or metadata.get('release', {}).get('version') != version
            or not re.fullmatch(r'[a-f0-9]{64}', checksum)):
        raise ValueError('Archive sidecar does not match the selected Windows build')
    if asset.get('digest') and asset['digest'] != f'sha256:{checksum}':
        raise ValueError('GitHub asset digest disagrees with the archive sidecar')
    return {'version': version, 'tag': tag, 'download': url, 'sha256': checksum}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--channel', choices=CHANNELS, default='stable')
    parser.add_argument('--testing', action='store_true', help='Select Chrome for Testing')
    parser.add_argument('--optimize', action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument('--installed', help='Compare against this four-component version')
    args = parser.parse_args()
    try:
        current = version_key(args.installed) if args.installed else None
        release = find_release(args.channel, args.testing, args.optimize)
        if current is not None:
            release['update_available'] = version_key(release['version']) > current
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'Update check failed: {error}', file=sys.stderr)
        return 1
    print(json.dumps(release, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

"""Reapply the verified MV2 patch after an installed Windows Chrome update."""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import mv2ctl

HERE = Path(__file__).resolve().parent
LOG = logging.getLogger(__name__)


def stamp(file):
    stat = file.stat()
    return [stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino]


def fingerprint(optimize):
    files = ['mv2watch.py', 'mv2ctl.py', 'mv2flow.py', 'mv2profiles.py']
    if optimize:
        files += ['mv2mods.py', 'native/windows-defaults.json', 'flag.txt']
    digest = hashlib.sha256()
    for name in files:
        digest.update((HERE / name).read_bytes())
    return digest.hexdigest()


def write_state(state, value):
    fd, temporary = tempfile.mkstemp(prefix='.watch-', dir=state.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream)
        os.replace(temporary, state)
    finally:
        Path(temporary).unlink(missing_ok=True)


def check(launcher, state, optimize):
    target = Path(mv2ctl.patch_target(str(launcher)))

    def identity():
        return {'launcher': stamp(launcher), 'dll': str(target), 'file': stamp(target),
                'optimize': optimize, 'patcher': fingerprint(optimize)}

    current = identity()
    try:
        saved = json.loads(state.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        saved = {}
    if saved == current:
        return

    # This check is repeated by the actual writer. Never stop the browser ourselves.
    try:
        mv2ctl.ensure_chromium_stopped(str(target))
    except SystemExit as error:
        LOG.debug('Waiting for Chrome to close: %s', error)
        return
    mv2ctl.check_size(str(target))
    _, status, _ = mv2ctl.analyze(str(target), verbose=False, with_discovery=False)
    if status == 'fail':
        LOG.error('Unsupported Chrome build at %s. DLL left unchanged.', target)
        write_state(state, current)
        return
    if status == 'patched' and not optimize:
        write_state(state, current)
        return
    if identity() != current or Path(mv2ctl.patch_target(str(launcher))) != target:
        LOG.info('Chrome changed during analysis. Will retry.')
        return
    python = Path(sys.executable)
    if python.name.lower() == 'pythonw.exe':
        python = python.with_name('python.exe')
    command = [str(python), '-E', '-s', str(HERE / 'mv2ctl.py'), 'apply', str(launcher),
               '--yes', '--optimize' if optimize else '--no-optimize']
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors='replace', timeout=240,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode:
        LOG.error('Patch attempt failed for %s:\n%s', target, result.stdout.strip())
        return
    # A launcher update during replacement leaves the new DLL for the next run.
    if Path(mv2ctl.patch_target(str(launcher))) != target:
        LOG.info('Chrome updated again. The new DLL will be checked on the next run.')
        return
    LOG.info('Patch ready for %s\n%s', target, result.stdout.strip())
    write_state(state, identity())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chrome', type=Path, required=True, help='Absolute path to the installed chrome.exe')
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument('--optimize', action='store_true', help='Also embed the startup defaults from flag.txt')
    args = parser.parse_args()
    if sys.platform != 'win32':
        parser.error('This watcher is for installed Windows Chrome')
    os.environ['PATH'] = str(Path(os.environ['SystemRoot']) / 'System32')
    launcher = args.chrome.resolve()
    if launcher.name.lower() not in ('chrome.exe', 'chromium.exe') or not launcher.is_file():
        parser.error('Pass the installed chrome.exe or chromium.exe')
    args.state_dir.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(args.state_dir / 'watch.log', maxBytes=1 << 20,
                                  backupCount=2, encoding='utf-8')
    logging.basicConfig(level=logging.INFO, handlers=[handler],
                        format='%(asctime)s %(levelname)s %(message)s')
    try:
        check(launcher, args.state_dir / 'state.json', args.optimize)
    except (OSError, ValueError, SystemExit, subprocess.TimeoutExpired) as error:
        LOG.error('Chrome check failed: %s', error)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

"""Fetch and verify immutable upstream Git commits; no moving latest branch."""
import json
import hashlib
from pathlib import Path
import shutil
import subprocess

LOCK = json.loads(Path(__file__).with_name('sources.json').read_text(encoding='utf-8'))
GHIDRA_PATHS = ['Ghidra/Features/Decompiler/src/decompile/cpp',
                'Ghidra/Features/Decompiler/src/decompile/zlib',
                'Ghidra/Processors/x86/data/languages']


def adapter_hashes():
    # Git for Windows may check out CRLF; source identity must survive that
    # conversion when a prebuilt artifact is used with the same source commit.
    return {p.name:hashlib.sha256(p.read_text(encoding='utf-8').encode('utf-8')).hexdigest()
            for p in Path(__file__).resolve().parent.iterdir()
            if p.suffix in ('.cpp','.hpp','.py','.json','.txt')}


def git(folder, *args):
    executable = shutil.which('git')
    if not executable:
        raise ValueError('Install Git for Windows and put git on PATH')
    return subprocess.run([executable, '-C', str(folder), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def verify(folder, component):
    if git(folder, 'rev-parse', 'HEAD') != LOCK[component+'_commit']:
        raise ValueError('Unexpected '+component+' commit; see ghidra/sources.json')
    paths = GHIDRA_PATHS+['LICENSE', 'NOTICE'] if component=='ghidra' else ['src/include', 'src/lib/x64_win_64']
    git(folder, 'diff', '--exit-code', 'HEAD', '--', *paths)
    if git(folder, 'ls-files', '--others', '--exclude-standard', '--', *paths):
        raise ValueError('Untracked upstream build inputs; use a clean checkout')


def prepare(cache, component):
    destination = Path(cache).resolve()/(component+'-'+LOCK[component+'_commit'][:12])
    if not (destination/'.git').is_dir():
        if destination.exists():
            raise ValueError('Source directory already exists without Git metadata: '+str(destination))
        destination.mkdir(parents=True)
        git(destination, 'init')
        git(destination, 'remote', 'add', 'origin', LOCK[component+'_repository'])
        git(destination, 'sparse-checkout', 'init', '--cone')
        paths = GHIDRA_PATHS if component=='ghidra' else ['src/include', 'src/lib/x64_win_64']
        git(destination, 'sparse-checkout', 'set', *paths)
        git(destination, 'fetch', '--depth=1', '--filter=blob:none', 'origin', LOCK[component+'_tag'])
        git(destination, 'checkout', '--detach', 'FETCH_HEAD')
    verify(destination, component)
    return destination if component=='ghidra' else destination/'src'

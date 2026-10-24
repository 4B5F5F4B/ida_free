"""Fetch and verify immutable upstream Git commits; no moving latest branch."""
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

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


def git(folder, *args, offline=False):
    executable = shutil.which('git')
    if not executable:
        raise ValueError('Install Git for Windows and put git on PATH')
    env = os.environ.copy()
    options = []
    if offline:
        # Partial clones can otherwise fetch blobs implicitly during diff.
        env['GIT_NO_LAZY_FETCH'] = '1'
        options = ['-c', 'remote.origin.promisor=false']
        for protocol in ('http', 'https', 'ssh', 'git', 'file', 'ext'):
            options += ['-c', 'protocol.'+protocol+'.allow=never']
    result = subprocess.run([executable, '-C', str(folder), *options, *args],
                            capture_output=True, text=True, env=env)
    if result.returncode:
        raise ValueError('Git failed in '+str(folder)+': '+result.stderr.strip())
    return result.stdout.strip()


def verify(folder, component, offline=False):
    folder = Path(folder)
    if git(folder, 'rev-parse', 'HEAD', offline=offline) != LOCK[component+'_commit']:
        raise ValueError('Unexpected '+component+' commit; see ghidra/sources.json')
    paths = GHIDRA_PATHS+['LICENSE', 'NOTICE'] if component=='ghidra' else ['src/include', 'src/lib/x64_win_64']
    git(folder, 'diff', '--exit-code', 'HEAD', '--', *paths, offline=offline)
    if git(folder, 'ls-files', '--others', '--exclude-standard', '--', *paths, offline=offline):
        raise ValueError('Untracked upstream build inputs; use a clean checkout')
    required = (['Ghidra/Features/Decompiler/src/decompile/cpp/libdecomp.cc',
                 'Ghidra/Features/Decompiler/src/decompile/zlib/zlib.h',
                 'Ghidra/Processors/x86/data/languages/x86.slaspec',
                 'Ghidra/Processors/x86/data/languages/x86-64.slaspec', 'LICENSE', 'NOTICE']
                if component=='ghidra' else ['src/include/ida.hpp', 'src/lib/x64_win_64/ida.lib'])
    if any(not (folder/name).is_file() for name in required):
        raise ValueError('Incomplete '+component+' source checkout: '+str(folder))


def prepare(cache, component, offline=False):
    destination = Path(cache).resolve()/(component+'-'+LOCK[component+'_commit'][:12])
    if not (destination/'.git').is_dir():
        if offline:
            raise ValueError('Offline source cache missing: '+str(destination)+'; run Download online first')
        if destination.exists():
            raise ValueError('Source directory already exists without Git metadata: '+str(destination))
        destination.parent.mkdir(parents=True, exist_ok=True)
        # Publish only complete checkouts; interrupted downloads can be retried.
        with tempfile.TemporaryDirectory(prefix=component+'-fetch-', dir=destination.parent) as temporary:
            stage = Path(temporary)/'source'
            stage.mkdir()
            print('Fetching pinned '+component+' sources...', flush=True)
            git(stage, 'init')
            git(stage, 'remote', 'add', 'origin', LOCK[component+'_repository'])
            git(stage, 'sparse-checkout', 'init', '--cone')
            paths = GHIDRA_PATHS if component=='ghidra' else ['src/include', 'src/lib/x64_win_64']
            git(stage, 'sparse-checkout', 'set', *paths)
            git(stage, 'fetch', '--depth=1', '--filter=blob:none', 'origin', LOCK[component+'_tag'])
            git(stage, 'checkout', '--detach', 'FETCH_HEAD')
            verify(stage, component, offline=True)
            stage.rename(destination)
    verify(destination, component, offline=offline)
    return destination if component=='ghidra' else destination/'src'

"""Ghidra integration for the portable PowerShell/Python installer."""
from pathlib import Path
import shutil
import tempfile

from ghidra import build, domain, install as plugin, sources
from . import core, native, windows


def download(cache, offline=False, ghidra_source=None, sdk_dir=None):
    domain.download(cache, offline)
    cache = Path(cache).resolve() / 'ghidra' / 'sources'
    source = Path(ghidra_source).resolve() if ghidra_source else sources.prepare(cache, 'ghidra', offline)
    sdk = Path(sdk_dir).resolve() if sdk_dir else sources.prepare(cache, 'sdk', offline)
    sources.verify(source, 'ghidra', offline=offline)
    sources.verify(sdk.parent, 'sdk', offline=offline)
    print('Pinned Ghidra and IDA SDK sources verified.', flush=True)
    return source, sdk


def has_manifest(root):
    return core.contained(root, plugin.MANIFEST).is_file()


def active(root):
    return has_manifest(root) and plugin.read_manifest(root)['status'] != 'uninstalled'


def require_closed(root):
    windows.require_closed(root)
    pids = windows.running_target(root / '.ida-free-headless/runtime', 'python.exe')
    if pids:
        raise ValueError(f'Stop headless MCP workers before changing Ghidra (PID: {pids})')


def verify(root):
    data = plugin.verify(root)
    print(f"Verified {len(data['files'])} Ghidra files; IDA core unchanged.", flush=True)
    return data


def prepare_install(root, cache, offline=False, artifact=None, jobs=6,
                    ghidra_source=None, sdk_dir=None):
    if not 1 <= jobs <= 64:
        raise ValueError('--build-jobs must be between 1 and 64')
    # An ordinary repeat install needs neither network nor a compiler.
    if artifact is None and active(root):
        data = verify(root)
        if data.get('sources') != sources.LOCK or data.get('adapter_sha256') != sources.adapter_hashes():
            raise ValueError('Another Ghidra build is installed; run GhidraUninstall before updating')
        print('Ghidra is already installed; skipping compilation.', flush=True)
        return None
    if artifact is None:
        if not shutil.which('git'):
            raise ValueError('Ghidra compilation needs Git for Windows on PATH; install Git or use -GhidraArtifact')
        try:
            env = native.compiler_environment()
        except (OSError, ValueError, RuntimeError) as exc:
            raise ValueError('Ghidra compilation needs Visual Studio/Build Tools with Desktop development with C++ '
                             'and a Windows SDK; install that workload or use -GhidraArtifact') from exc
        if not any(k.upper() == 'WINDOWSSDKDIR' for k in env):
            raise ValueError('Ghidra compilation needs a Windows SDK in the MSVC C++ workload')
        source, sdk = download(cache, offline, ghidra_source, sdk_dir)
        build_root = Path(cache).resolve() / 'ghidra' / 'builds'
        build_root.mkdir(parents=True, exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix='build-', dir=build_root))
        print('Building Ghidra locally; output and intermediate files: '+str(output), flush=True)
        artifact = build.build(source, sdk, output, jobs, offline=offline, package_cache=cache)
    artifact = Path(artifact).resolve(strict=True)
    plugin.preflight(root, artifact)
    return artifact


def install_prepared(root, artifact):
    # The unified CLI holds the target lock; do not try to acquire it again.
    require_closed(root)
    if artifact is None:
        return verify(root)
    return plugin.install(root, artifact, locked=True)


def uninstall(root):
    require_closed(root)
    return plugin.uninstall(root, locked=True)


def check_removal(root):
    require_closed(root)
    core.verify_files(root, plugin.read_manifest(root), allow_missing=True)

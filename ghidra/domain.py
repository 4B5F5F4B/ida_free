"""Bundle pinned pure-Python ida-domain dependencies in the Free installation."""
import json
from pathlib import Path
import shutil
import tempfile

LOCK = json.loads(Path(__file__).with_name('domain-lock.json').read_text(encoding='utf-8'))


def download(cache, offline=False):
    from ida_free_installer.downloads import fetch_asset
    return [fetch_asset(asset, cache, offline) for asset in LOCK['wheels']]


def stage(cache, destination, offline=False):
    from ida_free_installer.downloads import safe_extract
    archives = download(cache, offline)
    destination = Path(destination)
    with tempfile.TemporaryDirectory(prefix='ida-free-domain-') as temporary:
        site = Path(temporary)
        for archive in archives:
            if not archive.name.endswith('-py3-none-any.whl'):
                raise ValueError('ida-domain dependencies must be pure Python wheels')
            safe_extract(archive, site)
        files = sorted(p.relative_to(site) for p in site.rglob('*') if p.is_file())
        shutil.copytree(site, destination, dirs_exist_ok=True)
    return [destination / name for name in files]

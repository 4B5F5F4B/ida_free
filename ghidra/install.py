"""Install/verify/remove only this Ghidra plugin's hash-tracked files."""
import argparse
import contextlib
import json
from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from ida_free_installer import core
from ida_free_installer.downloads import sha256
from ida_free_installer.pe import PE
if __package__:
    from .sources import LOCK, adapter_hashes
else:
    from sources import LOCK, adapter_hashes

MANIFEST = '.ida-free-ghidra/manifest.json'


def destination(name):
    if name in ('ida_ghidra.dll','ida_free_ghidra_domain.py'): return 'plugins/'+name
    if name in ('ghidra_decompiler.py','ida_free_ghidra_hexrays.py'): return 'python/'+name
    if name.startswith('domain-site/') and name[len('domain-site/'):]:
        return '.ida-free-ghidra/site/'+name[len('domain-site/'):]
    if name.startswith('ida_ghidra_data/') and len(name.split('/'))==3:
        category, filename = name.split('/')[1:]
        if category=='languages' and Path(filename).suffix in ('.sla','.cspec','.pspec','.ldefs'):
            return 'plugins/'+name
        if category=='licenses' and filename.endswith('.txt'):
            return 'plugins/'+name
    raise ValueError('Unexpected plugin payload path: '+name)


def bundle(folder):
    folder=Path(folder).resolve(strict=True)
    data=json.loads((folder/'build.json').read_text(encoding='utf-8'))
    expected=adapter_hashes()
    if data.get('schema')!=1 or data.get('sources')!=LOCK or data.get('adapter_sha256')!=expected:
        raise ValueError('Artifact does not match these adapter/upstream sources; rebuild')
    required={'ida_ghidra.dll','ghidra_decompiler.py','ida_free_ghidra_domain.py',
              'ida_free_ghidra_hexrays.py',
              'domain-site/ida_domain/__init__.py','domain-site/ida_domain/pseudocode.py',
              'domain-site/packaging/__init__.py','domain-site/typing_extensions.py',
              'ida_ghidra_data/languages/x86.sla','ida_ghidra_data/languages/x86-64.sla',
              'ida_ghidra_data/languages/x86.ldefs','ida_ghidra_data/languages/x86win.cspec',
              'ida_ghidra_data/languages/x86-64-win.cspec'}
    if not required<=data['files'].keys(): raise ValueError('Incomplete runtime payload')
    seen=set()
    for name,digest in data['files'].items():
        target=destination(name).casefold()
        if target in seen or sha256(core.contained(folder,name))!=digest:
            raise ValueError('Duplicate or modified artifact: '+name)
        seen.add(target)
    pe=PE(folder/'ida_ghidra.dll')
    if pe.machine!=0x8664 or not {'PLUGIN','ida_ghidra_decompile','ida_ghidra_error','ida_ghidra_version'}<=pe.exports():
        raise ValueError('Invalid native plugin')
    return data


def read_manifest(root):
    data=json.loads(core.contained(root,MANIFEST).read_text(encoding='utf-8'))
    if data.get('schema')!=1 or Path(data['root']).resolve()!=root.resolve():
        raise ValueError('Invalid installation manifest')
    seen=set()
    for row in data['files']:
        name=row['path']
        if name.startswith('plugins/'): source=name[len('plugins/'):]
        elif name in ('python/ghidra_decompiler.py','python/ida_free_ghidra_hexrays.py'): source=name[len('python/'):]
        elif name.startswith('.ida-free-ghidra/site/'): source='domain-site/'+name[len('.ida-free-ghidra/site/'):]
        else: raise ValueError('Invalid installed path')
        if destination(source)!=name or name.casefold() in seen or type(row['owned']) is not bool or not re.fullmatch('[a-f0-9]{64}',row['sha256']):
            raise ValueError('Invalid installation file record')
        core.contained(root,name)
        seen.add(name.casefold())
    return data


def verify(root):
    data=read_manifest(root)
    if data['status']!='installed': raise ValueError('Installation is incomplete; uninstall before reinstalling')
    core.verify_files(root,data)
    return data


def preflight(root, artifact):
    """Validate the entire payload and conflicts before either installer writes."""
    release=bundle(artifact)
    expected={destination(name):digest for name,digest in release['files'].items()}
    if core.contained(root,MANIFEST).exists():
        data=read_manifest(root)
        if data['status']!='uninstalled':
            verify(root)
            if {r['path']:r['sha256'] for r in data['files']}!=expected:
                raise ValueError('Another build is installed; uninstall it before updating')
            return release, None
    rows=[]
    for name,digest in expected.items():
        path=core.contained(root,name)
        if path.exists() and (not path.is_file() or sha256(path)!=digest):
            raise ValueError('Existing file differs; preserving it: '+str(path))
        rows.append({'path':name,'sha256':digest,'owned':not path.exists()})
    return release, rows


def install(root, artifact, *, locked=False):
    root,artifact=Path(root).resolve(),Path(artifact).resolve()
    with contextlib.nullcontext() if locked else core.installation_lock(root):
        target=core.check_target(root)
        release,rows=preflight(root,artifact)
        if rows is None:
            print('Plugin is already installed and verified')
            return verify(root)
        data={'schema':1,'root':str(root),'status':'installing','target':target,'sources':LOCK,
              'adapter_sha256':release.get('adapter_sha256'),'files':rows}
        core.atomic_json(core.contained(root,MANIFEST),data)
        # Journal precedes writes. On interruption, uninstall removes only
        # matching owned files; unrelated or changed files are preserved.
        for name in release['files']:
            path=core.contained(root,destination(name))
            if not path.exists(): core.atomic_copy_new(core.contained(artifact,name),path)
        data['status']='installed'
        core.atomic_json(core.contained(root,MANIFEST),data)
        verify(root)
        print('Installed local Ghidra 12.2 plugin: '+str(root/'plugins/ida_ghidra.dll'))
        return data


def uninstall(root, *, locked=False):
    root=Path(root).resolve()
    with contextlib.nullcontext() if locked else core.installation_lock(root):
        data=read_manifest(root)
        core.verify_files(root,data,allow_missing=True)
        for row in reversed(data['files']):
            if row['owned']: core.contained(root,row['path']).unlink(missing_ok=True)
        data['status']='uninstalled'
        core.atomic_json(core.contained(root,MANIFEST),data)
        print('Removed owned Ghidra plugin files; preserved all other files')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=('install','verify','uninstall'))
    parser.add_argument('--ida-dir',type=Path,required=True)
    parser.add_argument('--artifact',type=Path,default=REPO/'.test-output/ghidra/artifact')
    args=parser.parse_args()
    if args.action=='install': install(args.ida_dir,args.artifact)
    elif args.action=='uninstall': uninstall(args.ida_dir)
    else:
        data=verify(args.ida_dir.resolve())
        print('Verified '+str(len(data['files']))+' plugin files; IDA core unchanged')

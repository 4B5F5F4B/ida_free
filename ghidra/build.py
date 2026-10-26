"""Build the Ghidra C++ core, Sleigh compiler, and IDA 9.4 plugin with MSVC."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
if __package__:
    from .sources import LOCK, prepare, verify, adapter_hashes
    from . import domain
else:
    from sources import LOCK, prepare, verify, adapter_hashes
    import domain

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO))
from ida_free_installer.native import compiler_environment
from ida_free_installer.pe import PE

CORE='xml marshal space float address pcoderaw translate opcodes globalcontext'.split()
DECCORE='''capability architecture options graph cover block cast typeop database cpool
comment stringmanage modelrules fspec action loadimage grammar varnode op type variable
varmap jumptable emulate emulateutil flow userop expression multiprecision funcdata
funcdata_block funcdata_op funcdata_varnode unionresolve pcodeinject heritage prefersplit
rangeutil ruleaction subflow blockaction merge double transform constseq bitfield coreaction
condexe override dynamic crc32 prettyprint printlanguage printc printjava memstate opbehavior
paramid signature'''.split()
SLEIGH='sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern semantics context slaformat compression filemanage'.split()
SLACOMP='slgh_compile slghparse slghscan'.split()
EXTRA='sleigh_arch inject_sleigh libdecomp'.split()

def digest(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def build(source,sdk,output,jobs=6,offline=False,package_cache=None):
    source,sdk,output=map(lambda p:Path(p).resolve(),(source,sdk,output))
    if not 1<=jobs<=64: raise ValueError('jobs must be 1..64')
    verify(source,'ghidra',offline=offline); verify(sdk.parent,'sdk',offline=offline)
    cpp=source/'Ghidra/Features/Decompiler/src/decompile/cpp'
    zlib=cpp.parent/'zlib'
    env=compiler_environment()
    tools=Path(next(v for k,v in env.items() if k.upper()=='VCTOOLSINSTALLDIR'))/'bin/Hostx64/x64'
    obj=output/'obj'; obj.mkdir(parents=True,exist_ok=True)
    artifact=output/'artifact'; artifact.mkdir(exist_ok=True)
    domain_payload=domain.stage(package_cache or REPO/'.cache', artifact/'domain-site', offline)
    names=sorted(set(CORE+DECCORE+SLEIGH+SLACOMP+EXTRA))
    sources=[cpp/(n+'.cc') for n in names]+sorted(zlib.glob('*.c'))+list((REPO/'ghidra').glob('*.cpp'))
    # Upstream 12.2's native lexer uses stoul for uint64_t. Windows long is
    # 32-bit; preserve 64-bit Sleigh constants without altering the checkout.
    generated=output/'generated'; generated.mkdir(exist_ok=True)
    lexer=(cpp/'slghscan.cc').read_text(encoding='utf-8')
    old='std::stoul(numtext,(size_t *)0,radix)'
    if lexer.count(old)!=1:
        raise ValueError('Unexpected Ghidra lexer; review the Windows integer patch')
    (generated/'slghscan.cc').write_text(lexer.replace(old,'std::stoull(numtext,(size_t *)0,radix)'),encoding='utf-8')
    sources=[generated/p.name if p.name=='slghscan.cc' else p for p in sources]
    # Cooperative cancellation at action and p-code rewrite boundaries. No
    # background thread accesses IDA; exceptions unwind the per-call engine.
    actions=(cpp/'action.cc').read_text(encoding='utf-8')
    for signature in ('int4 Action::perform(Funcdata &data)',
                      'int4 ActionPool::processOp(PcodeOp *op,Funcdata &data)'):
        old=signature+'\n\n{'
        if actions.count(old)!=1: raise ValueError('Unexpected Ghidra action API')
        actions=actions.replace(old,old+'\n  idagh::checkpoint();')
    actions='namespace idagh { void checkpoint(); }\n'+actions
    (generated/'action.cc').write_text(actions,encoding='utf-8')
    sources=[generated/p.name if p.name=='action.cc' else p for p in sources]
    flags=['/nologo','/c','/O2','/MT','/EHsc','/std:c++17','/bigobj','/Brepro',
           '/D_WINDOWS','/D__x86_64__','/DNOMINMAX','/DNO_GZIP','/D_CRT_SECURE_NO_WARNINGS',
           '/D_SCL_SECURE_NO_WARNINGS','/D__NT__','/D__EA64__',
           '/I'+str(cpp),'/I'+str(zlib),'/I'+str(sdk/'include'),'/I'+str(REPO/'ghidra')]
    headers={str(p):digest(p) for folder in (cpp,zlib,sdk/'include',REPO/'ghidra') for p in folder.iterdir() if p.suffix in ('.h','.hh','.hpp')}
    common=hashlib.sha256(json.dumps([flags,headers,digest(tools/'cl.exe')],sort_keys=True).encode()).hexdigest()
    def compile_one(path):
        target=obj/(path.name+'.obj'); stamp=target.with_suffix('.sha256')
        key=hashlib.sha256((common+digest(path)).encode()).hexdigest()
        if target.exists() and stamp.exists() and stamp.read_text()==key: return target
        command=[str(tools/'cl.exe'),*flags,'/TC' if path.suffix=='.c' else '/TP',str(path),'/Fo'+str(target)]
        run=subprocess.run(command,cwd=obj,env=env,capture_output=True,text=True,errors='replace')
        if run.returncode: raise RuntimeError(path.name+'\n'+run.stdout+run.stderr)
        stamp.write_text(key)
        return target
    objects={}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending={pool.submit(compile_one,p):p for p in sources}
        for i,future in enumerate(as_completed(pending),1):
            p=pending[future]; objects[p.name]=future.result()
            if i%20==0 or i==len(sources): print(f'Compiled {i}/{len(sources)}',flush=True)
    zobjects=[objects[p.name] for p in sorted(zlib.glob('*.c'))]
    def link(name,parts,extra):
        command=[str(tools/'link.exe'),'/NOLOGO','/INCREMENTAL:NO','/BREPRO','/MACHINE:X64',
                 '/OUT:'+str(artifact/name),*[str(objects[n+'.cc']) for n in parts],*[str(p) for p in zobjects],*extra]
        run=subprocess.run(command,cwd=obj,env=env,capture_output=True,text=True,errors='replace')
        if run.returncode: raise RuntimeError(run.stdout+run.stderr)
    link('sleigh.exe',CORE+SLEIGH+SLACOMP,[])
    link('ida_ghidra.dll',CORE+DECCORE+SLEIGH+EXTRA,
         ['/DLL',str(objects['engine.cpp']),str(objects['plugin.cpp']),str(sdk/'lib/x64_win_64/ida.lib'),
          '/IMPLIB:'+str(obj/'ida_ghidra.lib')])
    languages=artifact/'ida_ghidra_data/languages'
    shutil.copytree(source/'Ghidra/Processors/x86/data/languages',languages,dirs_exist_ok=True)
    for name in ('x86','x86-64'):
        command=[str(artifact/'sleigh.exe'),str(languages/(name+'.slaspec')),str(languages/(name+'.sla'))]
        run=subprocess.run(command,capture_output=True,text=True,errors='replace')
        if run.returncode: raise RuntimeError(run.stdout+run.stderr)
    pe=PE(artifact/'ida_ghidra.dll')
    if pe.machine!=0x8664 or not {'PLUGIN','ida_ghidra_decompile','ida_ghidra_error','ida_ghidra_version'}<=pe.exports():
        raise ValueError('Invalid plugin architecture or exports')
    shutil.copy2(REPO/'ghidra/ghidra_decompiler.py',artifact/'ghidra_decompiler.py')
    shutil.copy2(REPO/'ghidra/ida_free_ghidra_hexrays.py',artifact/'ida_free_ghidra_hexrays.py')
    shutil.copy2(REPO/'ghidra/ida_free_ghidra_domain.py',artifact/'ida_free_ghidra_domain.py')
    licenses=artifact/'ida_ghidra_data/licenses'; licenses.mkdir(exist_ok=True)
    for source_name,target_name in [('LICENSE','Ghidra-LICENSE.txt'),('NOTICE','Ghidra-NOTICE.txt')]:
        shutil.copy2(source/source_name,licenses/target_name)
    shutil.copy2(zlib/'zlib.h',licenses/'zlib-license-and-header.txt')
    shutil.copy2(REPO/'LICENSE',licenses/'Adapter-LICENSE.txt')
    shutil.copy2(REPO/'ghidra/NOTICE.txt',licenses/'Adapter-NOTICE.txt')
    payload=[artifact/'ida_ghidra.dll',artifact/'ghidra_decompiler.py',
             artifact/'ida_free_ghidra_domain.py',artifact/'ida_free_ghidra_hexrays.py',
             *domain_payload]+list(licenses.iterdir())
    payload+=sorted(p for p in languages.iterdir() if p.suffix in ('.sla','.cspec','.pspec','.ldefs'))
    manifest={'schema':1,'sources':LOCK,
              'adapter_sha256':adapter_hashes(),
              'files':{p.relative_to(artifact).as_posix():digest(p) for p in payload}}
    (artifact/'build.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    with zipfile.ZipFile(output/'ida-ghidra-12.2-ida94-windows-x64.zip','w',zipfile.ZIP_DEFLATED) as bundle:
        for path in [artifact/'build.json',*payload]: bundle.write(path,path.relative_to(artifact).as_posix())
    print('Built '+str(artifact),flush=True)
    return artifact

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--ghidra-source',type=Path)
    p.add_argument('--sdk-dir',type=Path)
    p.add_argument('--cache',type=Path,default=REPO/'.cache/ghidra')
    p.add_argument('--package-cache',type=Path,default=REPO/'.cache')
    p.add_argument('--output',type=Path,default=REPO/'.test-output/ghidra')
    p.add_argument('--jobs',type=int,default=6)
    p.add_argument('--offline',action='store_true')
    a=p.parse_args()
    build(a.ghidra_source or prepare(a.cache,'ghidra',a.offline),
          a.sdk_dir or prepare(a.cache,'sdk',a.offline),a.output,a.jobs,a.offline,a.package_cache)

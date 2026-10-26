"""Real local Ghidra integration tests in the existing Free headless MCP host."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import uuid

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO))
from ida_free_installer.mcp_smoke import Client
from ida_free_installer.smoke import make_fixture
from ida_free_installer.native import compiler_environment
from install import verify


def fixture32(path):
    data=bytearray(1024)
    data[:2]=b'MZ'; struct.pack_into('<I',data,0x3c,0x80)
    data[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',data,0x84,0x14c,1,0,0,0,224,0x102)
    opt=0x98
    struct.pack_into('<H',data,opt,0x10b)
    struct.pack_into('<III',data,opt+4,512,0,0)
    struct.pack_into('<IIII',data,opt+16,0x1010,0x1000,0,0x400000)
    struct.pack_into('<II',data,opt+32,4096,512)
    struct.pack_into('<HHHHHH',data,opt+40,6,0,0,0,6,0)
    struct.pack_into('<II',data,opt+56,8192,512)
    struct.pack_into('<HH',data,opt+68,3,0x100)
    struct.pack_into('<IIIIII',data,opt+72,0x100000,4096,0x100000,4096,0,16)
    section=opt+224; data[section:section+8]=b'.text\0\0\0'
    struct.pack_into('<IIII',data,section+8,64,4096,512,512)
    struct.pack_into('<I',data,section+36,0x60000020)
    code=bytes.fromhex('8b44240403442408c3')
    data[512:512+len(code)]=code
    code=bytes.fromhex('6a236a07e8e7ffffff83c408c3')
    data[528:528+len(code)]=code
    path.write_bytes(data)


def loop_fixture(folder):
    source=folder/'loop.c'
    source.write_text('''__declspec(dllexport) __declspec(noinline) int score(int n) {
    int sum=0;
    for (int i=0;i<n;++i) sum += (i&1) ? i*3 : i;
    return sum;
}
int entry(void) { return score(9); }
''')
    env=compiler_environment()
    tools=Path(next(v for k,v in env.items() if k.upper()=='VCTOOLSINSTALLDIR'))/'bin/Hostx64/x64'
    subprocess.run([str(tools/'cl.exe'),'/nologo','/O1','/GS-','/Zl','/c',str(source),'/Fo'+str(folder/'loop.obj')],env=env,check=True,capture_output=True)
    subprocess.run([str(tools/'link.exe'),'/NOLOGO','/NODEFAULTLIB','/ENTRY:entry','/SUBSYSTEM:CONSOLE',
                    '/OUT:'+str(folder/'loop.exe'),str(folder/'loop.obj')],env=env,check=True,capture_output=True)
    return folder/'loop.exe'


def run(root):
    verify(root)
    folder=REPO/'.test-output'/('ghidra-smoke-'+uuid.uuid4().hex[:10]); folder.mkdir(parents=True)
    report={'ok':False,'folder':str(folder)}
    client=Client(root,folder,150,state_dir='.ida-free-headless',entry='entry.py')
    def execute(code):
        value=client.tool('execute_python',code=code,timeout=90)
        if value.get('stderr'): raise AssertionError(value)
        return value['result']
    try:
        client.tool('reference',query='Functions get_at get_disassembly')
        for bits,make,ea in ((64,make_fixture,0x140001000),(32,fixture32,0x401000)):
            path=folder/f'fixture{bits}.exe'; make(path)
            opened=client.tool('open_database',path=str(path))
            assert opened['backend']=='idalib'
            code=f'''import ghidra_decompiler as gh, ida_funcs, ida_name, ida_bytes, ida_typeinf, idc, ctypes, os
ea={ea}
f=ida_funcs.get_func(ea)
assert f is not None
original=gh.get_pseudocode(f)
domain_text=db.pseudocode.get_text(ea)
assert domain_text==original.splitlines(),domain_text
assert db.pseudocode.get_text(f,remove_tags=False)==domain_text
assert db.functions.get_pseudocode(ea).to_text()==domain_text
assert db.pseudocode.decompile(f).to_text()==domain_text
import ida_hexrays
assert str(ida_hexrays.decompile(f)).splitlines()==domain_text
from ida_domain.pseudocode import PseudocodeError
try:
    db.pseudocode.get_text(0)
    raise AssertionError('Invalid address accepted by ida-domain')
except PseudocodeError as error:
    assert error.errea==0 and 'Ghidra' in str(error)
assert 'param_1 + param_2' in original or 'param_2 + param_1' in original, original
assert ':windows /' in original, original
assert ida_name.set_name(ea,'ghidra_add',ida_name.SN_CHECK)
assert idc.SetType(ea,'int {'__fastcall' if bits==64 else '__cdecl'} ghidra_add(int left, int right);')
typed=gh.decompile(ea+1)
assert 'ghidra_add' in typed and 'left' in typed and 'right' in typed, typed
caller=gh.decompile(ea+16)
assert 'ghidra_add' in caller and ('0x23' in caller or '35' in caller), caller
old=ida_bytes.get_bytes(ea,{6 if bits==64 else 9})
assert ida_bytes.patch_bytes(ea,bytes.fromhex('b82a000000c3')) is None
patched=gh.decompile(ea)
assert 'return 0x2a;' in patched or 'return 42;' in patched, patched
ida_bytes.patch_bytes(ea,old)
recovered=gh.decompile(ea)
assert '+' in recovered and 'left' in recovered, recovered
try:
    gh.decompile(0)
    raise AssertionError('Invalid address accepted')
except gh.GhidraError as error:
    assert 'No IDA function' in str(error)
k=ctypes.WinDLL('kernel32')
k.GetModuleHandleW.argtypes=[ctypes.c_wchar_p]; k.GetModuleHandleW.restype=ctypes.c_void_p
assert not k.GetModuleHandleW('Qt6Core.dll')
assert not k.GetModuleHandleW('Qt5Core.dll')
{{'pid':os.getpid(),'version':gh.version(),'original':original,'domain_text':domain_text,'typed':typed,'caller':caller,'patched':patched,'recovered':recovered,'no_qt':True}}
'''
            report[str(bits)]=execute(code)
            if bits==64:
                report['timeout']=execute('''import ida_segment,ida_ua,time
ea=0x180000000
assert ida_segment.add_segm(0,ea,ea+0x20000,'ghidra_timeout_test','CODE')
assert ida_segment.set_segm_addressing(ida_segment.getseg(ea),2)
data=bytes.fromhex('01d0')*50000+bytes.fromhex('c3')
ida_bytes.patch_bytes(ea,data)
assert ida_ua.create_insn(ea)>0
assert ida_funcs.add_func(ea,ea+len(data))
started=time.monotonic()
try:
    gh.decompile(ea,timeout_ms=100)
    raise AssertionError('Expected cooperative timeout')
except gh.GhidraError as error:
    message=str(error)
    assert 'timed out' in message,message
elapsed=time.monotonic()-started
recovered=gh.decompile(0x140001000)
assert 'left + right' in recovered
{'error':message,'seconds':elapsed,'recovered':True}
''')
                print('PASS: cooperative timeout and recovery in the same worker',flush=True)
            client.tool('close_database')
            print(f'PASS: {bits}-bit add, calling convention, names/types, caller, IDB byte patches, invalid input',flush=True)
        path=loop_fixture(folder)
        client.tool('open_database',path=str(path))
        report['loop']=execute('''import ghidra_decompiler as gh, ida_name, idc
ea=ida_name.get_name_ea(0,'score')
assert ea != idc.BADADDR
assert idc.SetType(ea,'int __fastcall score(int n);')
text=gh.decompile(ea)
assert 'score(' in text and ('while (' in text or 'for (' in text),text
assert 'if (' in text,text
{'ea':ea,'code':text}
''')
        print('PASS: optimized branch/loop function',flush=True)
        client.tool('close_database')
        report['ok']=True
    finally:
        client.close()
        (folder/'result.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('Results: '+str(folder/'result.json'),flush=True)
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--ida-dir',type=Path,required=True)
    run(p.parse_args().ida_dir.resolve())

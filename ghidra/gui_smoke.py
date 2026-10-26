"""Test plugin viewers in an owned IDA Free GUI process; leave user windows alone."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO))
from ida_free_installer import core
from ida_free_installer.smoke import make_fixture
from install import verify

SCRIPT=r'''
import json, os, traceback
from pathlib import Path
import ida_auto, ida_kernwin, ida_loader, ida_pro
import ghidra_decompiler as gh
folder=Path(os.environ['GHIDRA_GUI_TEST'])
report={'ok':False,'pid':os.getpid(),'views':[]}
phase=0
waits={}
plugin=None
def step():
    global phase,plugin
    try:
        if phase==0:
            assert ida_auto.auto_wait()
            action='Edit/Plugins/Ghidra 12.2 Decompiler'
            report['f5_actions']=[a for a in ida_kernwin.get_registered_actions()
                                  if ida_kernwin.get_action_shortcut(a)=='F5']
            assert report['f5_actions']==[action],report['f5_actions']
            report['version']=gh.version()
            report['code']=gh.decompile(0x140001000)
            from ida_domain import Database
            import ida_funcs
            db=Database.open()
            report['domain_text']=db.pseudocode.get_text(0x140001000)
            assert report['domain_text']==report['code'].splitlines()
            assert db.pseudocode.get_text(ida_funcs.get_func(0x140001000),False)==report['domain_text']
            plugin=ida_loader.load_plugin('ida_ghidra')
            assert plugin
        if phase in (0,2,4,6):
            if phase==6:
                ida_kernwin.activate_widget(ida_kernwin.find_widget('Ghidra 12.2 pseudocode'),True)
            else:
                assert ida_kernwin.jumpto(0x140001000 if phase!=4 else 0x140001010)
            def invoke():
                # IDA's menu action return value does not report plugin success;
                # check the resulting viewer on the next UI event instead.
                ida_kernwin.process_ui_action('Edit/Plugins/Ghidra 12.2 Decompiler')
                return False
            ida_kernwin.execute_ui_requests((invoke,))
        elif phase in (1,3,5,7):
            widget=ida_kernwin.find_widget('Ghidra 12.2 pseudocode')
            if not widget:
                waits[phase]=waits.get(phase,0)+1
                assert waits[phase]<50,'Plugin action did not open its viewer'
                return 100
            line=ida_kernwin.get_custom_viewer_curline(widget,False)
            assert 'Ghidra 12.2' in line,line
            report['views'].append(line)
            # One close is initiated by the user-facing UI path; the next
            # run tests our widget-invisible hook and recreation lifecycle.
            if phase==1:
                ida_kernwin.close_widget(widget,ida_kernwin.WCLS_SAVE)
        elif phase==8:
            report['ok']=True
            (folder/'result.json').write_text(json.dumps(report,indent=2))
            ida_kernwin.execute_ui_requests((lambda: ida_pro.qexit(0),))
            return -1
        phase+=1
        return 150
    except BaseException:
        report['error']=traceback.format_exc()
        (folder/'result.json').write_text(json.dumps(report,indent=2))
        ida_kernwin.execute_ui_requests((lambda: ida_pro.qexit(1),))
        return -1
timer=ida_kernwin.register_timer(150,step)
'''


def run(root):
    verify(root)
    if core.contained(root,core.MANIFEST).is_file():
        base=core.verify(root)
    else:
        setting=core.windows.Registry().get()
        if not setting: raise ValueError('GUI IDAPython needs Python3TargetDLL configured')
        base={'python_dll':os.path.expandvars(setting['value'])}
        core.check_python(base['python_dll'])
    folder=REPO/'.test-output'/('ghidra-gui-'+uuid.uuid4().hex[:10]); folder.mkdir(parents=True)
    (folder/'user').mkdir()
    fixture=folder/'fixture.exe'; make_fixture(fixture)
    script=folder/'test.py'; script.write_text(SCRIPT,encoding='utf-8')
    if ';' in str(script): raise ValueError('IDA script paths cannot contain a semicolon')
    env=core.clean_environment(root,base['python_dll'],folder/'user')
    env['GHIDRA_GUI_TEST']=str(folder)
    startup=subprocess.STARTUPINFO(); startup.dwFlags=subprocess.STARTF_USESHOWWINDOW; startup.wShowWindow=0
    process=subprocess.Popen([str(root/'ida.exe'),'-c','-TPortable executable for AMD64 (PE)',
                              '-L'+str(folder/'ida.log'),
                              f'-OIDAPython:run_script={script};run_script_when=ui_ready',str(fixture)],
                             cwd=root,env=env,startupinfo=startup)
    print(f'Owned Free GUI test PID {process.pid}: {folder}',flush=True)
    try:
        code=process.wait(timeout=90)
    except subprocess.TimeoutExpired:
        process.terminate(); process.wait(timeout=15)
        raise RuntimeError('Owned GUI test timed out; inspect '+str(folder/'ida.log'))
    report=json.loads((folder/'result.json').read_text())
    if code!=0 or not report['ok'] or report['pid']!=process.pid: raise AssertionError(report)
    print('PASS: default ida-domain Ghidra text, exclusive F5 binding, viewer lifecycle and GUI exit',flush=True)
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--ida-dir',type=Path,required=True)
    run(p.parse_args().ida_dir.resolve())

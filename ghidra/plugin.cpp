#define USE_STANDARD_FILE_FUNCTIONS
#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <bytes.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <segment.hpp>
#include <typeinf.hpp>
#include <lines.hpp>
#include <windows.h>
#include <filesystem>
#include <mutex>
#include <sstream>
#include "bridge.hpp"

namespace {
std::mutex engine_mutex;
thread_local std::string result, last_error;
std::string specs_path() {
  HMODULE module=nullptr;
  GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(&specs_path),&module);
  wchar_t path[32768];
  DWORD length=GetModuleFileNameW(module,path,32768);
  if(!length || length>=32768) throw std::runtime_error("Cannot locate plugin module");
  return (std::filesystem::path(path).parent_path()/"ida_ghidra_data"/"languages").string();
}
bool scalar(const tinfo_t &t, idagh::Type &out) {
  if(t.is_void()) { out={'v',0}; return true; }
  size_t size=t.get_size();
  if(size==0 || size>16) return false;
  if(t.is_ptr()) out={'p',static_cast<int>(size)};
  else if(t.is_floating()) out={'f',static_cast<int>(size)};
  else if(t.is_bool()) out={'b',static_cast<int>(size)};
  else if(t.is_integral() || t.is_enum()) out={t.is_signed()?'i':'u',static_cast<int>(size)};
  else return false;
  return true;
}
idagh::Request snapshot(ea_t address, unsigned timeout) {
  if(!is_main_thread()) throw std::runtime_error("Call on IDA's main thread via execute_sync");
  if(PH.id!=PLFM_386 || (!inf_is_64bit() && !inf_is_32bit_exactly()))
    throw std::runtime_error("This plugin supports x86 and x64 databases");
  func_t *target=get_func(address);
  if(!target) throw std::runtime_error("No IDA function contains this address");
  idagh::Request r;
  r.address=target->start_ea; r.timeout_ms=timeout; r.specs=specs_path();
  // Some headless loaders retain a default INF_FILETYPE; the recorded loader
  // name still identifies PE correctly in those databases.
  char loader[256]={0}; get_loader_name(loader,sizeof(loader));
  bool windows=inf_get_filetype()==f_PE || _stricmp(loader,"pe")==0;
  r.language=std::string("x86:LE:")+(inf_is_64bit()?"64":"32")+":default:"+(windows?"windows":"gcc");
  for(size_t i=0;i<get_func_qty();++i) {
    func_t *f=getn_func(i);
    qstring name; get_func_name(&name,f->start_ea);
    idagh::Function info; info.address=f->start_ea; info.name=name.c_str();
    info.no_return=(f->flags&FUNC_NORET)!=0;
    tinfo_t t; func_type_data_t details;
    if(get_tinfo(&t,f->start_ea) && t.get_func_details(&details) && scalar(details.rettype,info.output)) {
      info.typed=true; info.variadic=details.is_vararg_cc();
      if(!inf_is_64bit()) {
        switch(details.get_cc()) {
          case CM_CC_CDECL: info.convention="__cdecl"; break;
          case CM_CC_ELLIPSIS: info.convention="__cdecl"; break;
          case CM_CC_STDCALL: info.convention="__stdcall"; break;
          case CM_CC_FASTCALL: info.convention="__fastcall"; break;
          case CM_CC_THISCALL: info.convention="__thiscall"; break;
          default: info.typed=false;
        }
      }
      if(details.is_user_cc()) info.typed=false;
      for(const auto &arg:details) {
        idagh::Type parameter;
        if(!scalar(arg.type,parameter)) { info.typed=false; break; }
        info.inputs.push_back(parameter); info.parameters.emplace_back(arg.name.c_str());
      }
    }
    r.functions.push_back(std::move(info));
  }
  for(size_t i=0;i<get_nlist_size();++i) {
    ea_t ea=get_nlist_ea(i);
    if(!is_data(get_flags(ea))) continue;
    asize_t size=get_item_size(ea);
    if(size && size<=16) r.data.push_back({ea,get_nlist_name(i),static_cast<int>(size)});
  }
  for(segment_t *s=get_first_seg();s;s=get_next_seg(s->start_ea))
    if((s->perm&SEGPERM_READ) && !(s->perm&SEGPERM_WRITE)) r.readonly.push_back({s->start_ea,s->end_ea});
  return r;
}
}
namespace idagh {
bool read_bytes(uint64_t address,unsigned char *buffer,int size) { return get_bytes(buffer,size,address)==size; }
bool cancelled() { return user_cancelled(); }
}
extern "C" __declspec(dllexport) const char *ida_ghidra_version() { return "Ghidra 12.2 / IDA Free 9.4 / ABI 1"; }
extern "C" __declspec(dllexport) const char *ida_ghidra_error() { return last_error.c_str(); }
extern "C" __declspec(dllexport) const char *ida_ghidra_decompile(uint64_t ea,unsigned timeout_ms) {
  std::lock_guard<std::mutex> guard(engine_mutex);
  result.clear(); last_error.clear();
  try {
    if(timeout_ms<100 || timeout_ms>600000) throw std::runtime_error("Timeout must be 100..600000 ms");
    result=idagh::decompile(snapshot(ea,timeout_ms));
    return result.c_str();
  } catch(const std::exception &e) { last_error=e.what(); }
    catch(...) { last_error="Unexpected native Ghidra exception"; }
  return nullptr;
}

struct Plugin : public plugmod_t, public event_listener_t {
  strvec_t lines;
  TWidget *view=nullptr;
  ea_t view_ea=BADADDR;
  static void bind_f5() {
    if(!is_idaq()) return;
    qstring shortcut;
    if(get_action_shortcut(&shortcut,"hx:GenPseudo") && shortcut=="F5")
      update_action_shortcut("hx:GenPseudo","");
    update_action_shortcut("Edit/Plugins/Ghidra 12.2 Decompiler","F5");
  }
  Plugin() {
    hook_event_listener(HT_UI,this);
    bind_f5();
  }
  ssize_t idaapi on_event(ssize_t code,va_list args) override {
    // Plugins can register their actions after our init. Reconcile the
    // default decompile shortcut after loading and once the UI is ready.
    if(code==ui_ready_to_run || code==ui_plugin_loaded) bind_f5();
    if(code==ui_widget_invisible && va_arg(args,TWidget *)==view) {
      view=nullptr;
      lines.qclear();
    }
    return 0;
  }
  bool idaapi run(size_t) override {
    ea_t ea=view && (get_current_viewer()==view || get_current_widget()==view)
      ?view_ea:get_screen_ea();
    show_wait_box("Ghidra 12.2: decompiling locally...");
    const char *text=ida_ghidra_decompile(ea,60000);
    hide_wait_box();
    if(!text) { warning("Ghidra: %s",ida_ghidra_error()); return false; }
    if(view) { close_widget(view,WCLS_SAVE); view=nullptr; }
    lines.clear(); std::istringstream input(text); std::string line;
    while(std::getline(input,line)) lines.push_back(simpleline_t(line.c_str()));
    if(lines.empty()) return false;
    simpleline_place_t first, last(lines.size()-1);
    view=create_custom_viewer("Ghidra 12.2 pseudocode",&first,&last,&first,nullptr,&lines,nullptr,this);
    if(!view) return false;
    view_ea=ea;
    display_widget(view,WOPN_DP_TAB);
    return true;
  }
  ~Plugin() override {
    // IDA owns database-bound viewers and closes them during database teardown.
    // Do not reenter widget teardown from the plugmod destructor. The
    // invisible event clears our data as IDA closes its database-bound views.
    unhook_event_listener(HT_UI,this);
  }
};
static plugmod_t *idaapi init() { return PH.id==PLFM_386?new Plugin:nullptr; }
plugin_t PLUGIN={IDP_INTERFACE_VERSION,PLUGIN_MULTI|PLUGIN_PROC,init,nullptr,nullptr,
  "Local Ghidra 12.2 decompiler for IDA Free", "Decompile the current function with Ghidra",
  "Ghidra 12.2 Decompiler", "F5"};

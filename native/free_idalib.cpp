// Native headless UI host for the pinned IDA Free 9.4 kernel.
// Uses the SDK's callui/execute_sync/serve contracts; creates no windows and
// links no Qt components. The proprietary kernel is neither patched nor bundled.
#define USE_STANDARD_FILE_FUNCTIONS
#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <auto.hpp>
#include <windows.h>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include <string>

extern "C" __declspec(dllimport) char **idaapi init_kernel(callui_t (idaapi *)(ui_notification_t,...), int *, const char **);
extern "C" __declspec(dllimport) void idaapi term_kernel();
// These two exported startup functions have no public SDK declarations.
// Their 9.4 signatures and the supported kernel hash are locked by the installer.

static bool initialized=false, opened=false, logging=true;
static std::atomic<bool> cancelled(false), stopping(false);
static std::thread::id main_thread;
static HMODULE host_module;
static ea_t screen_ea=BADADDR;
static std::string requested_type;
static ea_t raw_basepara=0;
struct Work { exec_request_t *request; bool nowait; bool done=false; ssize_t result=-1; };
static std::mutex queue_mutex;
static std::condition_variable queue_changed;
static std::deque<std::shared_ptr<Work>> queue;

static void serve_loop()
{
  std::unique_lock<std::mutex> lock(queue_mutex);
  while (!stopping)
  {
    queue_changed.wait(lock, [] { return stopping || !queue.empty(); });
    if (stopping) break;
    auto work=queue.front(); queue.pop_front();
    lock.unlock();
    work->result=work->request->execute();
    if (work->nowait) delete work->request;
    lock.lock(); work->done=true; queue_changed.notify_all();
  }
  // Release pending synchronous callers only after the running request finishes.
  // Their exec_request_t storage may be owned by the blocked calling thread.
  for(auto &work:queue) {
    if(work->nowait) delete work->request;
    work->done=true;
  }
  queue.clear(); queue_changed.notify_all();
}

static callui_t idaapi dispatcher(ui_notification_t code,...)
{
  callui_t ret={};
  va_list args; va_start(args,code);
  switch(code)
  {
    case ui_msg:
    { const char *format=va_arg(args,const char*); va_list text=va_arg(args,va_list);
      if(logging) { char output[8192]; ret.i=qvsnprintf(output,sizeof(output),format,text); fputs(output,stderr); fflush(stderr); } break; }
    case ui_mbox:
    { int kind=va_arg(args,int); const char *format=va_arg(args,const char*); va_list text=va_arg(args,va_list);
      if(kind!=mbox_hide) { char output[8192]; qvsnprintf(output,sizeof(output),format,text); fputs(output,stderr); fputs("\n",stderr); fflush(stderr); } break; }
    case ui_is_msg_inited: ret.cnd=true; break;
    case ui_banner: ret.cnd=true; break;
    case ui_is_idaq: ret.cnd=false; break;
    case ui_get_kernel_version:
    { char *buf=va_arg(args,char*); size_t size=va_arg(args,size_t); if(buf && size) qstrncpy(buf,"9.4",size); ret.ssize=3; break; }
    case ui_broadcast:
    { va_list original; va_copy(original,args); long long magic=va_arg(args,long long);
      if(magic==IDALIB_API_MAGIC) {
        char *buf=va_arg(args,char*); size_t size=va_arg(args,size_t); void **handle=va_arg(args,void**);
        if(buf && size) GetModuleFileNameA(host_module,buf,(DWORD)size);
        if(handle) *handle=host_module;
        ret.ssize=1;
      } else ret.ssize=invoke_callbacks(HT_UI,code,original);
      va_end(original); break; }
    case ui_ask_buttons:
    { va_arg(args,const char*); va_arg(args,const char*); va_arg(args,const char*);
      ret.i=va_arg(args,int); break; }
    case ui_screenea: *va_arg(args,ea_t*)=screen_ea; break;
    case ui_set_cancelled: cancelled=true; break;
    case ui_clr_cancelled: cancelled=false; break;
    case ui_test_cancelled: ret.cnd=cancelled; break;
    case ui_execute_sync:
    { auto *request=va_arg(args,exec_request_t*); int flags=va_arg(args,int);
      if(std::this_thread::get_id()==main_thread && !(flags&MFF_NOWAIT)) ret.ssize=request->execute();
      else {
        auto work=std::make_shared<Work>(); work->request=request; work->nowait=(flags&MFF_NOWAIT)!=0;
        std::unique_lock<std::mutex> lock(queue_mutex);
        if(stopping) { ret.ssize=-1; break; }
        queue.push_back(work); queue_changed.notify_all();
        if(work->nowait) ret.ssize=1;
        else { queue_changed.wait(lock,[&] { return work->done; }); ret.ssize=work->result; }
      } break; }
    case ui_serve: serve_loop(); break;
    case ui_stop_serving:
    { std::lock_guard<std::mutex> lock(queue_mutex); stopping=true; queue_changed.notify_all(); break; }
    case ui_load_file:
    { va_arg(args,qstring*); qstring *filename=va_arg(args,qstring*); auto **li=va_arg(args,linput_t**);
      ushort flags=(ushort)va_arg(args,int); auto **loaders=va_arg(args,load_info_t**);
      load_info_t *chosen=requested_type.empty()?*loaders:nullptr;
      if(requested_type=="binary" || requested_type=="Binary file")
        ret.cnd=load_binary_file(filename->c_str(),*li,flags,0,raw_basepara,0,0);
      else {
        for(auto *p=*loaders;p;p=p->next) {
          if(!requested_type.empty() && requested_type==p->ftypename.c_str()) { chosen=p; break; }
          if(requested_type.empty() && p->ftype==f_PE) chosen=p;
        }
        if(chosen) ret.cnd=load_nonbinary_file(filename->c_str(),*li,nullptr,flags,chosen);
      }
      break; }
    default:
    { va_list copy; va_copy(copy,args); ret.ssize=invoke_callbacks(HT_UI,code,copy); va_end(copy); break; }
  }
  va_end(args);
  return ret;
}

extern "C" __declspec(dllexport) int init_library(int argc,char **argv)
{
  if(initialized) return 0;
  main_thread=std::this_thread::get_id();
  GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCSTR)&init_library,&host_module);
  // Free rejects IDA's batch flag. Our native dispatcher handles prompts on
  // stderr without enabling that flag or requesting a GUI/desktop event loop.
  batch=false;
  const char *defaults[]={"idalib64",nullptr};
  int count=argc>0?argc:1;
  const char **arguments=argc>0?const_cast<const char **>(argv):defaults;
  char **parsed=init_kernel(dispatcher,&count,arguments);
  for(int i=0;parsed && i<count;i++) qfree(parsed[i]);
  qfree(parsed);
  init_plugins(128);
  initialized=true;
  return 0;
}

extern "C" __declspec(dllexport) int open_database(const char *file,bool run_auto,const char *options)
{
  if(!initialized || opened) return -1;
  if(std::this_thread::get_id()!=main_thread || !file) return -1;
  stopping=false; cancelled=false; requested_type.clear(); raw_basepara=0;
  qstrvec_t parsed; channel_redirs_t positions;
  if(options && *options) parse_command_line(&parsed,&positions,options,0);
  std::vector<const char*> argv; argv.push_back("idalib64");
  for(const auto &s:parsed) {
    if(s=="-A" || s=="-B" || strncmp(s.c_str(),"-S",2)==0) return -2;
    // -T is a UI loader-selection switch, consumed by this host.
    if(strncmp(s.c_str(),"-T",2)==0) { requested_type=s.c_str()+2; continue; }
    if(strncmp(s.c_str(),"-b",2)==0) raw_basepara=strtoull(s.c_str()+2,nullptr,16);
    argv.push_back(s.c_str());
  }
  argv.push_back(file);
  int newfile=0;
  // The kernel consumes loader switches during initialization, not init_database.
  int argc=(int)argv.size();
  term_kernel();
  char **args=init_kernel(dispatcher,&argc,argv.data());
  init_plugins(128);
  int result=init_database(argc,args,&newfile);
  for(int i=0;args && i<argc;i++) qfree(args[i]);
  qfree(args);
  if(result==0) { opened=true; if(run_auto) auto_wait(); }
  return result;
}
extern "C" __declspec(dllexport) void close_database(bool save)
{
  if(opened) { if(!save) set_database_flag(DBFL_KILL); term_database(); opened=false; }
}
extern "C" __declspec(dllexport) void enable_console_messages(bool enable) { logging=enable; }
extern "C" __declspec(dllexport) void set_screen_ea(ea_t ea) { screen_ea=ea; }
extern "C" __declspec(dllexport) bool get_library_version(int *major,int *minor,int *build)
{ if(!major || !minor || !build) return false; *major=9; *minor=4; *build=260915; return true; }
extern "C" __declspec(dllexport) bool make_signatures(bool) { SetLastError(ERROR_NOT_SUPPORTED); return false; }
extern "C" __declspec(dllexport) unsigned ida_free_headless_abi() { return 1; }

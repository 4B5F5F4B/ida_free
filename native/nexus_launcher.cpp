// Portable console-script entry point for the unmodified ida-nexus worker CLI.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
#include <string>

static std::wstring quote(const std::wstring &value)
{
  std::wstring out=L"\"";
  size_t slashes=0;
  for(wchar_t c:value) {
    if(c==L'\\') { ++slashes; continue; }
    if(c==L'\"') out.append(slashes*2+1,L'\\');
    else out.append(slashes,L'\\');
    slashes=0; out+=c;
  }
  out.append(slashes*2,L'\\'); out+=L'\"';
  return out;
}

int wmain(int argc,wchar_t **argv)
{
  wchar_t path[32768];
  DWORD length=GetModuleFileNameW(nullptr,path,32768);
  if(!length || length>=32768) return 126;
  auto runtime=std::filesystem::path(path).parent_path().parent_path();
  auto python=runtime/L"python.exe";
  auto entry=runtime.parent_path()/L"nexus_entry.py";
  std::wstring command=quote(python.wstring())+L" "+quote(entry.wstring());
  for(int i=1;i<argc;i++) command+=L" "+quote(argv[i]);
  STARTUPINFOW startup={sizeof(startup)};
  PROCESS_INFORMATION process={};
  if(!CreateProcessW(python.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&startup,&process))
    return 126;
  CloseHandle(process.hThread);
  WaitForSingleObject(process.hProcess,INFINITE);
  DWORD status=1;
  GetExitCodeProcess(process.hProcess,&status);
  CloseHandle(process.hProcess);
  return (int)status;
}

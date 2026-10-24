// Native SleighArchitecture/LoadImage integration, informed by cseagle/blc.
// Local Ghidra 12.2 core; build.py documents the two small native-build patches.
#include "bridge.hpp"
#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "loadimage.hh"
#include "database.hh"
#include "funcdata.hh"
#include "printlanguage.hh"
#include <chrono>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>

namespace idagh {
namespace {
std::once_flag library;
thread_local std::chrono::steady_clock::time_point deadline;
}
void checkpoint() {
  if(std::chrono::steady_clock::now()>=deadline || cancelled())
    throw ghidra::LowlevelError("Ghidra decompilation cancelled or timed out");
}
namespace {
class Image : public ghidra::LoadImage {
  const Request &request;
  ghidra::Architecture &architecture;
public:
  Image(const Request &r, ghidra::Architecture &a)
    : LoadImage("IDA database"), request(r), architecture(a) {}
  void loadFill(ghidra::uint1 *buffer, ghidra::int4 size, const ghidra::Address &address) override {
    checkpoint();
    if(size<0 || !read_bytes(address.getOffset(),buffer,size))
      throw ghidra::DataUnavailError("IDA database has no bytes at the requested address");
  }
  std::string getArchType() const override { return "IDA"; }
  void adjustVma(long) override { throw ghidra::LowlevelError("IDA database addresses are fixed"); }
  void getReadonly(ghidra::RangeList &ranges) const override {
    for(const auto &r:request.readonly)
      if(r.end>r.begin) ranges.insertRange(architecture.getDefaultDataSpace(),r.begin,r.end-1);
  }
};
class Architecture : public ghidra::SleighArchitecture {
  const Request &request;
  void buildLoader(ghidra::DocumentStorage &) override {
    collectSpecFiles(*errorstream);
    loader=new Image(request,*this);
  }
public:
  Architecture(const Request &r, std::ostream &errors)
    : SleighArchitecture("IDA database",r.language,&errors),request(r) {}
};
ghidra::Datatype *type(Architecture &arch, const Type &t) {
  using namespace ghidra;
  if(t.kind=='v') return arch.types->getTypeVoid();
  if(t.kind=='p') return arch.types->getTypePointer(t.size,arch.types->getBase(1,TYPE_UNKNOWN),1);
  auto meta=t.kind=='i'?TYPE_INT:t.kind=='f'?TYPE_FLOAT:t.kind=='b'?TYPE_BOOL:TYPE_UINT;
  return arch.types->getBase(t.size,meta);
}
}
std::string decompile(const Request &request) {
  try {
    deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(request.timeout_ms);
    std::call_once(library,[&] { ghidra::startDecompilerLibrary(std::vector<std::string>{request.specs}); });
    std::ostringstream errors;
    Architecture arch(request,errors);
    ghidra::DocumentStorage documents;
    arch.init(documents);
    auto *scope=arch.symboltab->getGlobalScope();
    auto *space=arch.getDefaultCodeSpace();
    for(const auto &f:request.functions) {
      auto *symbol=scope->addFunction(ghidra::Address(space,f.address),f.name);
      auto &prototype=symbol->getFunction()->getFuncProto();
      prototype.setNoReturn(f.no_return);
      if(f.typed) {
        ghidra::PrototypePieces p;
        p.name=f.name;
        p.model=f.convention.empty()?arch.defaultfp:arch.getModel(f.convention);
        if(!p.model) p.model=arch.defaultfp;
        p.outtype=type(arch,f.output);
        p.firstVarArgSlot=f.variadic?static_cast<int>(f.inputs.size()):-1;
        p.innames=f.parameters;
        for(const auto &t:f.inputs) p.intypes.push_back(type(arch,t));
        prototype.setPieces(p);
        prototype.setInputLock(true);
        prototype.setOutputLock(true);
      }
    }
    for(const auto &d:request.data)
      scope->addSymbol(d.name,arch.types->getBase(d.size,ghidra::TYPE_UNKNOWN),
                       ghidra::Address(arch.getDefaultDataSpace(),d.address),ghidra::Address());
    auto *function=scope->findFunction(ghidra::Address(space,request.address));
    if(!function) throw std::runtime_error("Address is not an IDA function entry");
    arch.allacts.getCurrent()->reset(*function);
    if(arch.allacts.getCurrent()->perform(*function)<0)
      throw std::runtime_error("Ghidra analysis stopped before completion: "+errors.str());
    std::ostringstream code;
    code << "/* Ghidra 12.2: " << request.language << " / " << arch.defaultfp->getName() << " */\n";
    arch.print->setOutputStream(&code);
    arch.print->setMarkup(false);
    arch.print->setIndentIncrement(4);
    arch.print->docFunction(function);
    checkpoint();
    return code.str();
  } catch(const ghidra::LowlevelError &error) { throw std::runtime_error(error.explain); }
    catch(const ghidra::DecoderError &error) { throw std::runtime_error(error.explain); }
}
}

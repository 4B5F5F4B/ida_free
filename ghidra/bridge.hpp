#pragma once
#include <cstdint>
#include <string>
#include <vector>

// Keep the IDA SDK and Ghidra headers in different translation units.
namespace idagh {
struct Type { char kind='u'; int size=1; };
struct Function {
  uint64_t address=0;
  std::string name, convention;
  bool no_return=false, typed=false, variadic=false;
  Type output;
  std::vector<Type> inputs;
  std::vector<std::string> parameters;
};
struct Data { uint64_t address; std::string name; int size; };
struct Range { uint64_t begin, end; };
struct Request {
  uint64_t address;
  unsigned timeout_ms;
  std::string language, specs;
  std::vector<Function> functions;
  std::vector<Data> data;
  std::vector<Range> readonly;
};
bool read_bytes(uint64_t address, unsigned char *buffer, int size);
bool cancelled();
std::string decompile(const Request &request);
}

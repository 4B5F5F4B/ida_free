# 本地 Ghidra 12.2 反编译插件

为 Windows x64 的 IDA Free 9.4 提供原生 Ghidra 反编译功能，支持分析 x86、x64 数据库。GUI 使用 `Edit → Plugins → Ghidra 12.2 Decompiler` 或 `F5`；IDAPython/headless MCP 的 `ida_hexrays.decompile()`、`db.pseudocode.get_text()`、`db.pseudocode.decompile()` 和 `db.functions.get_pseudocode()` 默认使用 Ghidra，也可直接调用 `ghidra_decompiler` 模块。

所有反编译计算在本机 DLL 中完成。运行时不需要 Ghidra GUI、Java、独立反编译服务、Hex-Rays 反编译器或云服务。DLL 从当前 IDB 读取字节、函数名称、基础参数类型和数据符号，每次重新构建分析状态，因此可反映 IDA 中尚未保存的名称和字节修改。

## 使用

打开一个 x86/x64 数据库，把光标放在函数中，按 `F5`。伪代码在独立文本窗口中显示；再次运行会重新生成当前函数。插件加载后会将 F5 绑定到 Ghidra，并解除原有 `hx:GenPseudo` 动作的 F5 绑定，避免快捷键冲突。该窗口支持查看和复制文本，目前没有 Hex-Rays 的变量编辑、ctree 导航或双击同步功能。

在 IDAPython 中：

```python
from ida_domain import Database

db = Database.open()
lines = db.pseudocode.get_text(0x140001000)  # 返回 List[str]
print("\n".join(lines))
func = db.functions.get_pseudocode(0x140001000)  # PseudocodeFunction
print(func)                                   # 完整文本
print(func.to_text())                          # List[str]
```

安装器将原版 `ida-domain`、`packaging`、`typing_extensions` 放在当前 Free 的 `.ida-free-ghidra/site/` 下，无需安装 MCP 或使用 IDA Pro 的 Python 环境。启动插件仅在所属的 IDA 9.4 安装目录内生效，通过 `python/ida_free_ghidra_hexrays.py` 在进程内替换 `ida_hexrays.decompile_function`、`decompile_func`、`decompile` 和 `hexrays_failure_t`，并更新已经导入的 `idaapi` 对应入口。它不改写共享 `site-packages` 或原版 `ida_hexrays.py`，也不替换 `ida_domain` 的方法。若当前环境已有 `ida-domain`，复用已安装的库；缺少时加载 Free 的独立副本。

`get_text()` 保留地址/`func_t` 输入、`remove_tags` 参数和逐行字符串列表返回值。`db.pseudocode.decompile()`、`db.functions.get_pseudocode()` 返回原版 `PseudocodeFunction` 包装的 Ghidra 文本对象，支持 `str()`、`.to_text()`、`.entry_ea` 和 `.header_lines`；读取 ctree、microcode、局部变量等原生 Hex-Rays 数据会明确报出不支持。

直接调用 `ida_hexrays.decompile(ea, hf)` 时，成功返回支持 `str()` 和 `.get_pseudocode()` 的文本对象，失败返回 `None` 并在 `hf.code`、`hf.errea`、`hf.str` 中写入原因。`ida_domain` 上层据此抛出 `PseudocodeError`，不会再因空的原生 `hexrays_failure_t` 指针触发 SWIG 类型错误。支持默认 flags=0、`DECOMP_NO_WAIT`、`DECOMP_NO_CACHE`、`DECOMP_GXREFS_NOUPD`；其他标志返回不支持的错误。结果不缓存，不回退到 Hex-Rays。

直接调用 Ghidra（返回完整 `str`）：

```python
import ghidra_decompiler as gh

print(gh.version())
print(gh.decompile(0x140001000))       # 替换为实际函数地址
print(gh.decompile())                 # GUI 当前光标所在函数
```

在当前 headless MCP 的 `execute_python` 中：

```python
f = db.functions.get_at(0x140001000)  # 替换为实际函数地址
pseudo = db.pseudocode.get_text(f)
pseudo
```

这里返回 Python `List[str]`。MCP 的工具集合不变，通过已有 `execute_python` 调用即可。

`timeout_ms` 默认 60000，范围 100–600000。例如 `gh.decompile(f, timeout_ms=10000)`。它在指令解码和优化步骤之间检查时间，是协作式超时，不是严格的进程终止期限。失败会抛出 `gh.GhidraError`；无需重新启动 IDA 即可继续处理其他函数。GUI 运行时显示可取消的等待框。

## 安装与复制到新电脑

默认安装入口会自动下载锁定源码、在目标电脑编译并部署 Ghidra，同时安装 IDAPython 和 headless IDA MCP，无需额外执行 `HeadlessInstall`。目标电脑需要已安装的 IDA Free 9.4、Git for Windows（在 PATH 中）和 Visual Studio/Build Tools 的 Desktop development with C++ 工作负载（含 MSVC x64、Windows SDK）。构建工具需自行预装；PowerShell 入口会自动引导 Python，无需预装 Python。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action Verify -IdaDir 'C:\Program Files\IDA Free 9.4'
```

先关闭该目录的 IDA 和 headless MCP worker。在同一 Windows 用户下以足够权限运行，`-IdaDir` 填写另一台电脑的实际路径。默认编译并行数是 6，可传 `-BuildJobs 4`。构建输出保存在 `-CacheDir` 下的 `ghidra/builds/build-*`，源码在 `ghidra/sources`；不依赖开发电脑的绝对路径。缺少构建工具、源码或文件冲突时会报错，构建及冲突预检发生在 IDAPython 安装之前。

单独补装、校验、卸载插件（不更改 IDAPython 和 Python 注册表）：

```powershell
.\Install-IDAPython.ps1 -Action GhidraInstall -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action GhidraVerify -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action GhidraUninstall -IdaDir 'C:\Program Files\IDA Free 9.4'
```

重复 `Install` / `GhidraInstall` 会校验已安装插件并跳过重新编译。源码构建标识不匹配时会提示先执行 `GhidraUninstall` 再安装，包括升级此前没有 `get_text` 适配的版本，避免错误地跳过新组件。`-SkipGhidra` 仅用于 `Install` / `Download`，只跳过 Ghidra；同时加 `-SkipMCP` 才仅处理 IDAPython。默认 `Verify` 检查 IDAPython 和已安装的 Ghidra/headless MCP，默认 `Uninstall` 依次卸载 headless MCP、Ghidra、IDAPython；另装的 GUI MCP 仍须先执行 `MCPUninstall`。

离线构建：联网电脑运行 `-Action Download -CacheDir 'D:\ida-free-cache'`，再把仓库和完整缓存（含 `.git`）复制到目标电脑，运行默认安装命令并加 `-CacheDir 'D:\ida-free-cache' -Offline`。仅准备 Ghidra 源码可用 `-Action GhidraDownload`，不需要 IDA 路径或编译器。`-Offline` 禁止下载，包括 Git 部分克隆的隐式拉取。已有干净源码可传 `-GhidraSource 'D:\src\ghidra' -SdkDir 'D:\src\ida-sdk\src'`；提交必须与锁文件一致。

已构建的 `ida-ghidra-12.2-ida94-windows-x64.zip` 包含 DLL、编译好的 Sleigh 处理器描述、Python 包装模块、Domain 适配插件及依赖库、构建清单及许可证。依赖版本和 SHA-256 固定在 `ghidra/domain-lock.json`，`Download` / `GhidraDownload` 会准备离线构建所需的 wheel 缓存。预编译包已包含依赖，安装时不再下载。解压到独立目录，使用与构建对应的本仓库代码安装：

```powershell
.\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4' -GhidraArtifact 'D:\downloads\ida-ghidra-artifact'
```

`-GhidraArtifact` 免去 Ghidra 的 Git/C++ 构建，指向包含 `build.json` 的解压目录，不能直接传 ZIP。默认 `Install` 还包含 headless MCP；没有 C++ 编译器时需同时提供 `-NativeDir`，或加 `-SkipMCP`。加 `-Action GhidraInstall` 可仅部署插件，无需构建工具。原有 `python ghidra/build.py` / `python ghidra/install.py` 入口仍可使用。

在尚未安装过本插件的新电脑上，GUI 也可以手动安装：把包内 `ida_ghidra.dll` 和整个 `ida_ghidra_data` 文件夹复制到 IDA 的 `plugins` 目录。需要 Python 调用时，将 `ghidra_decompiler.py`、`ida_free_ghidra_hexrays.py` 放入 IDA 的 `python` 目录并配置 IDAPython；将 `ida_free_ghidra_domain.py` 放入 `plugins`，将 `domain-site` 内容复制到 `.ida-free-ghidra/site`，重启后上述反编译接口默认使用 Ghidra。手动复制不会生成安装器的归属清单。

安装路径：

- `plugins/ida_ghidra.dll`：原生插件，GUI 使用不依赖 IDAPython。
- `plugins/ida_ghidra_data/`：x86/x64 Sleigh 文件、编译器描述和许可证。
- `python/ghidra_decompiler.py`：IDAPython/headless 调用入口。
- `python/ida_free_ghidra_hexrays.py`：`ida_hexrays` 底层反编译和错误信息的 Ghidra 文本适配。
- `plugins/ida_free_ghidra_domain.py`：在 Free 启动时启用底层适配，补充本地依赖路径。
- `.ida-free-ghidra/site/`：原版 ida-domain 及其纯 Python 依赖、包元数据和许可证。
- `.ida-free-ghidra/manifest.json`：安装文件归属和 SHA-256 清单。

Python 调用需要 IDAPython，headless MCP 需要本仓库的 headless 适配环境，默认 `Install` 已包含二者。单独下载 IDA Free 不会自动包含这些组件。已运行的 GUI 重新打开后会发现插件；headless 新建数据库工作进程可直接导入模块。

插件安装器校验 Free 9.4、文件哈希和源版本；遇到不同内容的既有文件会停止。单独的 `GhidraInstall` 不改写 `ida.exe`、`ida.dll`、`idalib.dll`、许可证、注册表或 MCP 配置；默认 `Install` 中的 IDAPython 阶段会配置 Python 注册表。更新时先关闭使用此插件的 IDA/worker，再卸载旧插件并安装新包：

```powershell
python ghidra/install.py uninstall --ida-dir 'D:\Program Files\IDA Free 9.4'
```

卸载仅删除安装器新增且哈希未变化的文件，保留既有文件、用户修改和无关内容。

## 从源码构建

需要 Python 3.11+、Git for Windows，以及带有 Desktop development with C++ 工作负载的 Visual Studio/Build Tools。无需 Java、Gradle、CMake、Flex 或 Bison。

```powershell
python ghidra/build.py --output .test-output/ghidra --jobs 6
python ghidra/install.py install --ida-dir 'D:\Program Files\IDA Free 9.4' --artifact .test-output/ghidra/artifact
```

直接调用 `ghidra/build.py` 时，`--package-cache` 指定 wheel 缓存（默认 `.cache`），`--cache` 指定上游源码缓存；离线构建也必须预先准备对应 wheel。

首次构建从官方 Git 仓库稀疏检出锁定版本。也可使用已有、未修改的官方检出：

```powershell
python ghidra/build.py --ghidra-source 'D:\src\ghidra-12.2' --sdk-dir 'D:\src\ida-sdk\src' --output .test-output/ghidra
```

[sources.json](../ghidra/sources.json) 固定 Ghidra **12.2** 的 `Ghidra_12.2_build` 提交 `8ca9077040cc43cd790babcfccf19475622a3e9a`，以及 IDA SDK 9.4 提交 `2a9143f2f4abd7f54fe20d1e40fb68391d19c4cb`。12.2 是本次查询时（2026-10-24）的最新稳定版，发布于 2026-10-22。[官方发布](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build)

构建工具编译 Ghidra C++ 核心、原生 Sleigh 编译器及 IDA 适配层，再生成 `x86.sla`、`x86-64.sla`。在构建目录生成两处明确标记的补丁：Windows 上将 Sleigh 的 64 位整数解析从 `stoul` 改为 `stoull`；在 Ghidra 优化动作中加入协作式超时检查。原始上游检出保持不变。

设计参考 [cseagle/blc](https://github.com/cseagle/blc) 的 `SleighArchitecture` / `LoadImage` 原生集成思路。本适配层针对 IDA 9.4 独立实现，未复制或链接 blc 的 GPL 实现。Ghidra 核心遵循 Apache-2.0，bundled zlib 遵循 zlib 许可证；包内附带原始声明和适配层说明。

## 验证与边界

```powershell
python -m unittest discover -s tests -v
python ghidra/smoke.py --ida-dir 'D:\Program Files\IDA Free 9.4'
python ghidra/gui_smoke.py --ida-dir 'D:\Program Files\IDA Free 9.4'
```

集成测试创建自己的 PE 和数据库，不执行测试 PE。已验证当前 Free 9.4 的 GUI 加载、窗口关闭/重开/替换/退出，以及官方 MCP `backend=idalib` 下的 x86/x64 参数恢复、函数名和基础类型、调用关系、字节补丁即时生效、优化后的分支/循环、无效地址报错、超时后继续处理其他函数。headless 测试确认没有加载 Qt。

支持普通 x86/x64 原生代码；PE 使用 Windows ABI，其他输入默认选择 GCC/SysV 描述。其他架构、16 位代码、自定义 ABI、Go/Rust 特殊调用约定不在当前验证范围内。原始二进制中的 Windows x64 代码需要额外的 ABI 选择适配，目前应使用带有正确加载器信息的 PE 数据库。

目前传递基础整数、浮点数、布尔值和指针宽度，不完整传递结构体/联合体/数组、指针目标类型、自定义寄存器参数、局部变量名、导入函数原型或 C++ 类型体系；不支持的原型交给 Ghidra 推断。符号中的 `int4`/`uint4` 表示 4 字节整数，`xunknownN` 表示 N 字节未知类型。输出是辅助分析的伪代码，不能保证恢复出原始源码或可直接编译的程序。

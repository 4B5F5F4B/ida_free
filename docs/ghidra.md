# 本地 Ghidra 12.2 反编译插件

为 Windows x64 的 IDA Free 9.4 提供原生 Ghidra 反编译功能，支持分析 x86、x64 数据库。GUI 使用 `Edit → Plugins → Ghidra 12.2 Decompiler` 或 `F5`；IDAPython/headless MCP 使用独立的 `ghidra_decompiler` 模块。

所有反编译计算在本机 DLL 中完成。运行时不需要 Ghidra GUI、Java、独立反编译服务、Hex-Rays 反编译器或云服务。DLL 从当前 IDB 读取字节、函数名称、基础参数类型和数据符号，每次重新构建分析状态，因此可反映 IDA 中尚未保存的名称和字节修改。

## 使用

打开一个 x86/x64 数据库，把光标放在函数中，按 `F5`。伪代码在独立文本窗口中显示；再次运行会重新生成当前函数。插件加载后会将 F5 绑定到 Ghidra，并解除原有 `hx:GenPseudo` 动作的 F5 绑定，避免快捷键冲突。该窗口支持查看和复制文本，目前没有 Hex-Rays 的变量编辑、ctree 导航或双击同步功能。

在 IDAPython 中：

```python
import ghidra_decompiler as gh

print(gh.version())
print(gh.decompile(0x140001000))       # 替换为实际函数地址
print(gh.decompile())                 # GUI 当前光标所在函数
```

在当前 headless MCP 的 `execute_python` 中：

```python
import ghidra_decompiler as gh

f = db.functions.get_at(0x140001000)  # 替换为实际函数地址
pseudo = gh.get_pseudocode(f)
pseudo
```

这里返回 Python `str`。**`db.functions.get_pseudocode(f)` 仍然走 Hex-Rays，不能用它调用本插件**；本项目没有替换或伪造 Hex-Rays 的 `cfunc_t`、ctree 或 ida_domain 接口。MCP 的工具集合不变，通过已有 `execute_python` 调用即可。

`timeout_ms` 默认 60000，范围 100–600000。例如 `gh.decompile(f, timeout_ms=10000)`。它在指令解码和优化步骤之间检查时间，是协作式超时，不是严格的进程终止期限。失败会抛出 `gh.GhidraError`；无需重新启动 IDA 即可继续处理其他函数。GUI 运行时显示可取消的等待框。

## 安装与复制到新电脑

默认安装入口会自动下载锁定源码、在目标电脑编译并部署 Ghidra，同时安装 IDAPython。目标电脑需要已安装的 IDA Free 9.4、Git for Windows（在 PATH 中）和 Visual Studio/Build Tools 的 Desktop development with C++ 工作负载（含 MSVC x64、Windows SDK）。构建工具需自行预装；PowerShell 入口会自动引导 Python，无需预装 Python。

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

重复 `Install` / `GhidraInstall` 会校验已安装插件并跳过重新编译。更新到另一构建需先卸载旧插件。`-SkipGhidra` 仅用于 `Install` / `Download`，恢复只处理 IDAPython 的行为。默认 `Verify` 检查 IDAPython 和已安装的 Ghidra，默认 `Uninstall` 会卸载二者；已有 MCP/headless 仍须按主文档先卸载。

离线构建：联网电脑运行 `-Action Download -CacheDir 'D:\ida-free-cache'`，再把仓库和完整缓存（含 `.git`）复制到目标电脑，运行默认安装命令并加 `-CacheDir 'D:\ida-free-cache' -Offline`。仅准备 Ghidra 源码可用 `-Action GhidraDownload`，不需要 IDA 路径或编译器。`-Offline` 禁止下载，包括 Git 部分克隆的隐式拉取。已有干净源码可传 `-GhidraSource 'D:\src\ghidra' -SdkDir 'D:\src\ida-sdk\src'`；提交必须与锁文件一致。

已构建的 `ida-ghidra-12.2-ida94-windows-x64.zip` 包含 DLL、编译好的 Sleigh 处理器描述、Python 包装模块、构建清单及许可证。解压到独立目录，使用与构建对应的本仓库代码安装：

```powershell
.\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4' -GhidraArtifact 'D:\downloads\ida-ghidra-artifact'
```

该方式无需 Git 或 C++ 编译器；`-GhidraArtifact` 指向包含 `build.json` 的解压目录，不能直接传 ZIP。加 `-Action GhidraInstall` 可仅部署插件。原有 `python ghidra/build.py` / `python ghidra/install.py` 入口仍可使用。

在尚未安装过本插件的新电脑上，GUI 也可以手动安装：把包内 `ida_ghidra.dll` 和整个 `ida_ghidra_data` 文件夹复制到 IDA 的 `plugins` 目录，再重新启动 IDA。需要 Python 调用时，将 `ghidra_decompiler.py` 放入 IDA 的 `python` 目录并配置 IDAPython。手动复制不会生成安装器的归属清单。

安装路径：

- `plugins/ida_ghidra.dll`：原生插件，GUI 使用不依赖 IDAPython。
- `plugins/ida_ghidra_data/`：x86/x64 Sleigh 文件、编译器描述和许可证。
- `python/ghidra_decompiler.py`：IDAPython/headless 调用入口。
- `.ida-free-ghidra/manifest.json`：安装文件归属和 SHA-256 清单。

Python 调用仍需安装 IDAPython；headless MCP 仍需本仓库的 headless 适配环境。单独下载 IDA Free 不会自动包含这些组件。已运行的 GUI 重新打开后会发现插件；headless 新建数据库工作进程可直接导入模块。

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

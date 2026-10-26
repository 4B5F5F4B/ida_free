# IDA Free 9.4 版本增强

现已提供 [Ghidra 12.2 本地反编译插件](docs/ghidra.md)：原生 DLL 支持 x86/x64，GUI 使用 `F5`，IDAPython/headless MCP 的 `ida_hexrays.decompile()`、`db.functions.get_pseudocode()` 和 `db.pseudocode.get_text()` 默认通过 Ghidra 获取伪代码。安装包附带 Free 独立的 ida-domain 依赖和启动适配，不修改 IDA Pro 的 Python 库。运行时不需要 Java、Hex-Rays 反编译器或云服务。

给 **Windows x64 的 IDA Free 9.4** 安装匹配的 IDAPython 9.4.0。脚本从官方源下载组件、校验 SHA-256、检查内核导入接口，并配置 Python。**不需要 IDA Pro，也不需要预装 Python，不修改 `ida.exe`、`ida.dll` 或许可证。**

默认 `Install` 一次安装 **IDAPython + Ghidra + headless IDA MCP**，不需要再运行 `HeadlessInstall`。安装器下载锁定源码和 Python 包，编译 Ghidra 及原生 headless 宿主，安装到 `-IdaDir`。需要 Git for Windows 和 Visual Studio/Build Tools 的 **Desktop development with C++** 工作负载（含 MSVC x64、Windows SDK）。同时提供 `-GhidraArtifact` 和 `-NativeDir` 匹配构建包时，无需 Git/MSVC。只安装 IDAPython 可加 `-SkipGhidra -SkipMCP`；两个开关分别跳过对应组件。详见 [Ghidra 安装说明](docs/ghidra.md)和 [headless 说明](docs/headless.md)。

官方并未将 IDAPython 列为 IDA Free 的支持功能。本项目基于特定 Free 9.4 构建的实际验证；安装前会检查版本、架构和 ABI，最终是否可用以 `Smoke` 运行测试为准。[官方说明](https://hex-rays.com/faqs/am-i-getting-access-to-the-ida-development-kits-with-ida-free)

现已提供官方 Hex-Rays ida-mcp 的两种 Free 适配：[原生 headless](docs/headless.md) 使用本项目编译的 `idalib.dll` 宿主，让官方 Nexus 在独立 Python 工作进程中执行静态分析；[GUI 模式](docs/mcp.md) 用于连接已有窗口。两者均支持打开数据库、执行 IDAPython、保存修改和多客户端租约。

一次完成默认安装，并验证 headless 服务：

```powershell
.\Install-IDAPython.ps1 -Action Install -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action HeadlessSmoke -IdaDir 'C:\Program Files\IDA Free 9.4'
```

安装成功会显示 `.ida-free-headless/mcp-config.json` 的路径。将其中的 `ida-free-headless` 项加入客户端 MCP 配置并重新连接；安装器不会修改现有客户端配置。`HeadlessInstall` 仍可用于已有 IDAPython 的安装单独补装 MCP。已实测 `backend=idalib`、无 Qt 模块/窗口、反汇编、类型/字符串/引用、保存重开、超时恢复和原始二进制加载。详见 [headless 安装、调用和边界](docs/headless.md)。

## 在另一台电脑上使用

前提：已安装并能正常启动 IDA Free 9.4，许可证已由使用者自行配置。使用 64 位 Windows PowerShell 5.1 或 PowerShell 7。**IDA 的安装路径使用英文/ASCII 字符，允许空格**；本机原版 Free 在中文路径下不能加载自带 DLL，脚本会提前拒绝这种目标路径。

1. 下载本仓库 ZIP 并解压，或使用有权限的 GitHub 账号克隆私有仓库。
2. 确认上述 Git/MSVC 构建工具已就绪，关闭目标安装目录里的 IDA 和 headless MCP worker，打开 PowerShell，进入本仓库。
3. 运行以下命令，将路径替换为目标电脑实际的安装目录：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4'
```

首次安装会编译 Ghidra C++ 核心、Sleigh 描述和 headless 宿主，耗时取决于网络和 CPU，可用 `-BuildJobs 4` 调整 Ghidra 编译并行数（默认 6）。Ghidra/MCP 构建和文件冲突检查在写入 IDAPython 之前完成。成功后反编译插件、`idalib.dll` 及 `.ida-free-headless/mcp-config.json` 均位于指定 IDA 目录；重启 IDA，在 x86/x64 函数中按 `F5` 使用本地反编译。

写入 `Program Files` 通常需要管理员权限，请在**同一 Windows 用户账号**下提升 PowerShell 权限；不要切换为另一个管理员账号，因为 Python 设置写入当前用户的 HKCU。`-ExecutionPolicy Bypass` 只用于这一次进程，不改变系统执行策略。

4. 运行实际集成测试：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-IDAPython.ps1 -Action Smoke -IdaDir 'C:\Program Files\IDA Free 9.4'
```

测试生成一个很小的 PE 样本，启动真实的 Free GUI 进程进行分析，检查 51 个 Python 绑定、函数字节、注释读写及 Python 插件执行，然后退出。测试不运行样本的机器码。默认超时 90 秒，遇到许可证或其他对话框时会报告日志位置，不会把超时误报为成功。

5. 使用安装目录中生成的启动器：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Program Files\IDA Free 9.4\Start-IDA-Free.ps1'
```

可加 `-DatabasePath 'D:\samples\example.i64'` 打开数据库。在现有 PowerShell 中传入额外 IDA 参数时，使用显式数组，例如 `& 'C:\Program Files\IDA Free 9.4\Start-IDA-Free.ps1' -IdaArguments @('-z20')`；不要把 `-OIDAPython:...` 当成 PowerShell 自身的命名参数。

打开数据库后，底部命令行应显示 `Python`。按 `Ctrl+.` 输入：

```python
import idaapi, sys
print(idaapi.get_kernel_version(), sys.version)
```

`Alt+F7` 可执行 `.py` 脚本，`Shift+F2` 打开脚本命令窗口。第三方 Python 插件放入 IDA 的 `plugins` 目录。

默认安装 Ghidra 后，无需额外配置即可获取反编译文本：

```python
from ida_domain import Database
db = Database.open()
print("\n".join(db.pseudocode.get_text(0x140001000)))  # 替换为实际函数地址
print(db.functions.get_pseudocode(0x140001000))
```

`get_text()` 返回 `List[str]`，支持 `func_t` 和 `remove_tags` 参数；`db.functions.get_pseudocode()` / `db.pseudocode.decompile()` 返回可用 `str()`、`.to_text()` 读取的 `PseudocodeFunction`。适配接入当前 Free 进程的 `ida_hexrays` 底层反编译入口，提供 Ghidra 文本，不提供 Hex-Rays ctree/microcode。升级此前的 Ghidra 构建时，先执行 `GhidraUninstall`，再重新 `Install` / `GhidraInstall`。

## Python 与共享配置

默认安装独立的 **CPython 3.13.17 x64 embeddable**，放到目标目录的 `.ida-free-idapython/runtime/`。它不注册为系统 Python，也不修改全局 `PATH`。包含标准库，不包含 pip、PySide6、QtPy 等第三方依赖；需要这些依赖的插件应使用自行配置的完整 Python 环境。

可以选择现有的 CPython 3.11、3.12 或 3.13 x64（需要同目录的 `python.exe`、`python3.dll` 及标准库）：

```powershell
.\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4' -PythonDll 'C:\Python311\python311.dll'
```

IDAPython 通过 `HKCU\Software\Hex-Rays\IDA\Python3TargetDLL` 选取运行库。**这个设置由当前用户的各个 IDA 安装共享**，安装器会记录原值，然后指向所选运行库。若同时使用 IDA Pro，可通过 `-PythonDll` 选用它原本的兼容 Python，避免切换版本。

启动器会仅在子进程中清理继承的 `IDADIR`、`PYTHONHOME`、`PYTHONPATH`、`VIRTUAL_ENV`、`IDAPYTHON_VENV_EXECUTABLE` 等覆盖配置，以免已有的 Pro 或虚拟环境影响 Free；不修改用户级环境变量。正常直接启动 `ida.exe` 也可加载插件，但若机器上配置了这些覆盖变量，建议使用启动器。

安装清单绑定目标路径和当前用户的 Python 设置。如果移动安装目录、切换 Windows 用户或升级 IDA，请先卸载再安装。

## 校验、重复安装、卸载

```powershell
.\Install-IDAPython.ps1 -Action Verify -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action Uninstall -IdaDir 'C:\Program Files\IDA Free 9.4'
```

- 重复运行 `Install` 会校验现有清单，不重复覆盖文件。要更换 Python，先 `Uninstall` 再带 `-PythonDll` 安装。
- 已安装的 Ghidra/headless MCP 会校验完整性并跳过构建及下载。`Verify` 同时检查 IDAPython 和已安装的 Ghidra/headless MCP；`Uninstall` 先检查所有组件的文件完整性，再依次卸载 headless MCP、Ghidra 和 IDAPython。若另装了 GUI MCP，仍需先执行 `MCPUninstall`。
- 单独更新组件可使用 `GhidraUninstall` / `GhidraInstall` 或 `HeadlessUninstall` / `HeadlessInstall`；原有独立管理命令保留。
- 已有文件与发布包完全一致时会接管校验，但标记为“原已存在”，卸载时保留；内容不同则在写入前停止。
- 卸载只移除本工具新安装且未被修改的文件。用户修改过的文件会导致卸载停止，避免丢失改动。
- 仅当共享注册表值仍等于本次安装的值时，卸载才恢复旧值；用户后来选择的其他 Python 会保留。旧 DLL 已不存在时不会恢复无效路径。
- 清单在写入文件前落盘。安装中断后可运行 `Uninstall` 恢复，再重试。写入失败会尝试自动回滚。
- 三个组件各自记录安装清单。预检失败时不开始安装；若后续写入中断，整体命令返回失败，保留此前已安装组件。MCP 写入失败会尝试回滚自身；仍有中断清单时按提示运行 `HeadlessUninstall`，Ghidra 中断则运行 `GhidraUninstall`，然后重试 `Install`。
- 缓存、测试数据库、日志和生成的 `__pycache__` 会保留。安装目录中的 `.ida-free-idapython/manifest.json`、`last-smoke.json` 和 `tests/` 可用于诊断。

`Verify` 校验文件完整性和配置；`Smoke` 才是实际加载及执行验证，二者不能互相替代。

## 离线使用

先在联网电脑准备缓存：

```powershell
.\Install-IDAPython.ps1 -Action Download -CacheDir 'D:\ida-free-cache'
```

默认 `Download` 同时准备 IDAPython/Python、Ghidra/IDA SDK 源码、headless SDK 归档和 MCP wheel，需要 Git，不需要编译器。离线目标电脑仍需 Git 和 MSVC/Windows SDK；完整复制缓存中的 `ghidra/sources`，包括隐藏的 `.git` 目录。使用预编译 Ghidra/native 包时可免去构建工具。只准备 IDAPython 可加 `-SkipGhidra -SkipMCP`，离线安装时也须加上相同参数。

将仓库代码和缓存目录一同复制到另一台电脑：

```powershell
.\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4' -CacheDir 'D:\ida-free-cache' -Offline
.\Install-IDAPython.ps1 -Action Smoke -IdaDir 'C:\Program Files\IDA Free 9.4' -CacheDir 'D:\ida-free-cache' -Offline
```

缺失或损坏的缓存会明确报错，`-Offline` 不发出下载请求。默认缓存目录是 `%LOCALAPPDATA%\ida-free-idapython\cache`。私有仓库本身需要 GitHub 权限，公开上游组件的下载不需要 GitHub 令牌。

## 实现与范围

组件版本和哈希锁定在 [assets.json](assets.json)：

| 组件 | 来源 |
| --- | --- |
| IDAPython 9.4.0 | [HexRaysSA/ida-sdk v9.4.0-sdk.1](https://github.com/HexRaysSA/ida-sdk/releases/tag/v9.4.0-sdk.1) 的 Windows 发布包 |
| `idapython.cfg` | 同一 SDK 提交 `2a9143f2f4abd7f54fe20d1e40fb68391d19c4cb` |
| CPython 3.13.17 x64 | [Python.org 官方发布](https://www.python.org/downloads/release/python-31317/)的 embeddable ZIP |

仓库不含 IDA、许可证、反编译数据库或第三方二进制。安装时下载官方组件，遵循各组件自身的许可证。

Free 9.4 仍不接受 Pro 的 `-S` 和 `-A` 自动化参数。本项目使用 IDAPython 的 `-OIDAPython:run_script=...;run_script_when=ui_ready` 选项启动测试，不改变 Free 的这些限制。用户脚本路径在该选项中不能含分号。首次导入任意程序仍可能出现格式、PDB、许可证等对话框。

支持范围是 Windows x64、IDA Free 9.4 的匹配 ABI。没有保证任意第三方插件或其他 IDA 版本的兼容性。详细依据和测试边界见 [docs/validation.md](docs/validation.md)。

## 开发与测试

安装器只使用 Python 标准库，要求 Python 3.11+；MCP 运行依赖由锁文件固定并单独安装：

```powershell
python -m unittest discover -s tests -v
python installer.py download --cache-dir .cache
python installer.py install --ida-dir 'C:\Program Files\IDA Free 9.4'
python installer.py smoke --ida-dir 'C:\Program Files\IDA Free 9.4'
```

CI 执行 Windows 单元测试、PowerShell 语法检查，并从公开 SDK 编译本项目的原生 headless 宿主。真实 IDA 集成测试需要使用者自行提供合法的本地 Free 安装，不把 IDA 文件或许可证上传到 CI。

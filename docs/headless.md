# 原生 headless MCP

本模式让官方 `ida-mcp → ida-nexus → idapro` 调用 Free 9.4 内核，`open_database` 返回 `backend: "idalib"`。工作进程是独立 Python，实测未加载 Qt，也未创建窗口。六个 MCP 工具及 Nexus 的启动、租约、取消和数据库服务代码均使用锁定的官方包，未替换后端实现。

Free 原版没有 `idalib.dll`。本项目从 [native/free_idalib.cpp](../native/free_idalib.cpp) 编译兼容宿主，提供内核初始化、加载器选择、`execute_sync` 主线程队列和 `serve` 事件循环。这是本项目的兼容实现，并非 Hex-Rays 为 Free 发布或支持的 idalib。构建只使用公开 SDK，不依赖 Pro 安装或复制 Pro DLL；原有 `ida.exe`、`ida.dll`、许可证不变。

## 安装

要求 Windows x64、已配置许可证的 **Free 9.4.260915.1d72b8c0**、完整匹配的 IDAPython 9.4，以及无分号的 ASCII 安装路径（可以包含空格）。宿主调用了两个未公开声明的内核启动导出，因此安装器固定检查 `ida.dll` SHA-256，拒绝未经验证的版本；不能只改版本号绕过检查。

默认 `Install` 已包含 IDAPython、Ghidra 和 headless MCP，无需再执行 `HeadlessInstall`。源码构建需要 Visual Studio / Build Tools 的 **Desktop development with C++** 工作负载和 Windows SDK；默认 Ghidra 构建还需要 Git。

```powershell
.\Install-IDAPython.ps1 -Action Install -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action HeadlessSmoke -IdaDir 'C:\Program Files\IDA Free 9.4'
```

安装器自动下载并校验公开 SDK 源码归档，调用 MSVC x64 编译。SDK 提交和哈希见 [headless-lock.json](../headless-lock.json)，Python 包版本见 [mcp-lock.json](../mcp-lock.json)。无需预装 Python、pip 或 uv。

已有完整 IDAPython 时仍可用 `-Action HeadlessInstall` 单独补装；`-Action Install -SkipMCP` 可跳过默认 MCP 安装。`-NativeDir` 同时适用于 `Install` 和 `HeadlessInstall`。无构建工具的完整安装需要同时指定 `-GhidraArtifact` 和 `-NativeDir`，或用 `-SkipGhidra -NativeDir` 安装 IDAPython + MCP。

没有 C++ 构建工具时，从本私有仓库 **同一提交的成功 Actions 运行**下载 `ida-free-native-<commit>` 产物，解压后指定目录：

```powershell
.\Install-IDAPython.ps1 -Action HeadlessInstall -IdaDir 'C:\Program Files\IDA Free 9.4' -NativeDir 'D:\ida-free-native'
```

目录应包含 `idalib.dll`、`ida-nexus.exe`、`build.json`。安装器检查源码/SDK 指纹、架构、导出和二进制哈希；这些检查用于一致性验证，产物应来自可信构建。也可以在另一台 Windows 机器手动编译：

```powershell
python native/build.py --cache-dir .cache --output native-artifact
```

安装增加根目录的 `idalib.dll` 和 `.ida-free-headless/`。独立 Python 3.13、官方包、MCP 日志和 Nexus 注册记录都在该目录；headless 安装不改共享的 `Python3TargetDLL`。已有 `.ida-free-mcp` GUI 模式可继续使用，两者隔离注册目录。

## Agent 连接与调用

将生成的 `.ida-free-headless/mcp-config.json` 中 `ida-free-headless` 项加入客户端 MCP 配置并重新连接。客户端需要同一 Windows 用户的本地文件访问权限。示例：

```json
{
  "mcpServers": {
    "ida-free-headless": {
      "command": "C:\\Program Files\\IDA Free 9.4\\.ida-free-headless\\runtime\\python.exe",
      "args": [
        "C:\\Program Files\\IDA Free 9.4\\.ida-free-headless\\entry.py",
        "stdio",
        "--agent=codex"
      ]
    }
  }
}
```

TOML 客户端使用相同 `command` 和 `args`。现有客户端不会因安装文件而自动切换。入口设置 `IDA_NEXUS_IDALIB_ONLY=1`，清理继承的 Pro/Python 覆盖变量，并固定 Free 内核路径。

典型工具调用顺序：

1. `reference(query="Functions.get_disassembly get_all")` 查询官方 API。
2. `open_database(path="D:\\samples\\sample.exe")` 打开 PE 或 `.i64`。
3. `execute_python(code="[(f.start_ea, db.functions.get_disassembly(f)) for f in db.functions]")` 获取函数与反汇编；`db` 和 `ida_domain` 已在执行环境中。
4. `save_database()` 保存修改；`close_database()` 释放当前租约。

`list_databases()` 列出隔离环境中的实例。多数据库可通过 `instance_id` 指定目标；同一数据库的多个客户端共享工作进程，最后一个租约释放时关闭。stdio EOF 也会释放租约。

原始二进制可以使用：

```json
{
  "path": "D:\\samples\\raw.bin",
  "load_options": {
    "processor": "metapc",
    "file_type": "binary",
    "image_base": 16384,
    "entry_point": 16384
  }
}
```

加载地址按字节指定，须 16 字节对齐。加载选项仅影响新建数据库。自动选取 PE 加载器；指定其他类型时必须与可用加载器名称匹配。未验证全部格式和处理器。

## 验证与边界

安装 [Ghidra 12.2 原生插件](ghidra.md) 后，`execute_python` 中的 `db.pseudocode.get_text(f)` 默认使用本地 Ghidra，返回 `List[str]`；`db.functions.get_pseudocode(f)` 和 `db.pseudocode.decompile(f)` 返回可用 `str()` / `.to_text()` 读取的 `PseudocodeFunction`，底层 `ida_hexrays.decompile(f)` 也使用 Ghidra。也可调用 `ghidra_decompiler.get_pseudocode(f)` 获取完整字符串。结果只提供文本，不包含原生 Hex-Rays ctree/microcode。

`HeadlessSmoke` 启动真实 MCP stdio 服务并调用全部六个工具。每次创建新样本/数据库，检查以下行为后才写入成功结果：

- `backend=idalib`、Free 9.4 内核的实际模块路径、宿主 ABI、Python 进程，以及无 Qt 模块/窗口。
- 两个函数的反汇编、交叉引用、自动识别字符串、函数类型、重命名、注释及字节补丁。
- 保存并重新打开数据库，核对修改持久化。
- 双客户端共享、租约释放、执行超时取消及后续执行恢复。
- 原始二进制加载地址、多数据库隔离、错误输入后当前数据库仍可用。
- EOF 释放和进程清理，以及测试前后已有 GUI 进程不变。

报告：`.ida-free-headless/last-smoke.json`；每次测试独立记录在 `tests/<nonce>/`。MCP 日志在 `logs/sessions/`，原生工作进程日志在 `nexus/logs/`。`HeadlessVerify` 校验安装完整性，不能替代实际运行测试。

这是静态分析用宿主。GUI 控件、调试器、签名文件生成和一般 UI 插件不在支持范围；`make_signatures` 明确返回不支持。默认宿主不提供本地 Hex-Rays 反编译能力；Ghidra 插件提供独立的本地文本接口。内核的批处理开关保持关闭，宿主拒绝 `-A/-B/-S`；无窗口运行由原生 UI 分派实现。需要额外交互的加载器、许可证或插件可能失败，应查看日志。

CI 在 Windows Python 3.11/3.13 上检查安装事务和脚本语法，另外从公开 SDK 构建并保存本项目的原生产物。CI 没有 IDA/许可证，真实逆向分析测试由本地合法安装完成；同机独立目录测试不等同于已在另一台实体电脑验证。

## 离线、升级和卸载

```powershell
# 联网环境准备默认安装的全部缓存。
.\Install-IDAPython.ps1 -Action Download -CacheDir 'D:\ida-cache'
.\Install-IDAPython.ps1 -Action HeadlessInstall -IdaDir 'C:\Program Files\IDA Free 9.4' -CacheDir 'D:\ida-cache' -Offline -NativeDir 'D:\ida-free-native'
.\Install-IDAPython.ps1 -Action HeadlessVerify -IdaDir 'C:\Program Files\IDA Free 9.4'
# 关闭该 headless 配置的 MCP 客户端/工作进程后执行。
.\Install-IDAPython.ps1 -Action HeadlessUninstall -IdaDir 'C:\Program Files\IDA Free 9.4'
```

没有 `-NativeDir` 时会使用本机 MSVC 和已缓存的 SDK 构建。默认安装在写入 IDAPython 前暂存 MCP 并检查全部目标文件冲突；重复安装只校验已有组件。写入清单后逐文件部署，MCP 部署失败时回滚自身；卸载只删除自身新建且未被修改的文件，保留数据库、日志、测试报告和预先已有的相同文件。`HeadlessDownload` 仍可仅准备 MCP 缓存。升级采用关闭客户端、卸载、安装的流程。默认 `Uninstall` 会先卸载 headless MCP，再卸载 Ghidra 和 IDAPython；另行安装的 GUI MCP 需先执行 `MCPUninstall`。

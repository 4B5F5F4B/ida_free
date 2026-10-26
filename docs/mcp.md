# IDA MCP / Free 9.4 适配

本文介绍可选的 GUI/Qt 模式。默认 `Install` 已安装[原生 headless MCP 和官方 idalib 后端](headless.md)；GUI 模式仍需 `MCPInstall`，两种配置可以独立安装和卸载。

## 验证结论

当前 Windows x64 Free 9.4 安装匹配的 IDAPython 后，可以运行官方 IDA MCP 的 GUI 服务和 ida-domain 数据库 API。官方默认启动流程不能直接用于 Free：Free 不含 `idat.exe` / `idalib.dll`，并拒绝 `-A`、`-S`。本项目增加 Qt 承载进程、隔离依赖、安装器及端到端测试，保留官方 MCP 协议和六个工具。

参考本机 Professional 9.5 的布局和官方 Nexus 的三个后端启动流程后，无需复制 Pro 文件。Free 的 `ida.exe`、`ida.dll`、许可证均保持原状。这里实现的是基于 Qt 的自动化，仍需要可用的 Windows 桌面会话，不提供原生 idat/idalib，也不把 Free 的云反编译器变成本地 Pro 反编译器。

上游依据：[ida-mcp README](https://github.com/HexRaysSA/ida-mcp/blob/5a305eed7d484df414f96da1185b20a52a6f210f/README.md)、[官方 GUI 插件入口](https://github.com/HexRaysSA/ida-mcp/blob/5a305eed7d484df414f96da1185b20a52a6f210f/ida_mcp_plugin.py)。安装清单锁定：

| 组件 | 版本 |
| --- | --- |
| ida-mcp | 20261023.0.2 |
| ida-nexus | 0.14.1 |
| ida-domain | 0.5.1 |
| idapro Python 包 | 0.0.12 |
| zeromcp | 1.10.3 |
| packaging | 26.3 |
| typing_extensions | 4.16.0 |
| MCP 外部运行时 | CPython 3.13.17 x64 embeddable |

`idapro` 是 ida-domain 的包依赖；安装此 wheel 不会补充 Free 缺少的原生 idalib。所有 wheel 从 PyPI 官方文件地址下载，URL、大小限制和 SHA-256 记录在 [mcp-lock.json](../mcp-lock.json)。直接安全解包通用 wheel，无需预装 Python、Git、uv 或 pip。保留 wheel 的许可证和元数据。

## 安装与连接

前提：Windows x64、不含分号的 ASCII 安装路径、能正常启动并已配置许可证的 Free 9.4，以及本仓库安装的完整 IDAPython 9.4。也接受此前已安装的匹配 IDAPython，会审计 52 个原生模块和选定的 Python DLL。

```powershell
# 仅需 GUI MCP 时可跳过默认 headless；已有 IDAPython 可跳过此条。
.\Install-IDAPython.ps1 -Action Install -SkipMCP -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action MCPInstall -IdaDir 'C:\Program Files\IDA Free 9.4'
.\Install-IDAPython.ps1 -Action MCPSmoke -IdaDir 'C:\Program Files\IDA Free 9.4'
```

MCP 的服务端、依赖、插件、用户配置目录和 Nexus 实例记录都位于目标安装的 `.ida-free-mcp/`。MCP 安装不改共享 `Python3TargetDLL`，也不改用户全局 Pro 插件、全局 Python 环境或现有客户端配置。它记录当前选定的 IDAPython DLL；之后若切换该 DLL，需要卸载并重装 MCP。

将 `.ida-free-mcp/mcp-config.json` 中的 `mcpServers.ida-free` 项合并到客户端配置。生成结果使用绝对路径，例如：

```json
{
  "mcpServers": {
    "ida-free": {
      "command": "C:\\Program Files\\IDA Free 9.4\\.ida-free-mcp\\runtime\\python.exe",
      "args": [
        "C:\\Program Files\\IDA Free 9.4\\.ida-free-mcp\\server.py",
        "stdio",
        "--agent=codex"
      ]
    }
  }
}
```

配置格式由客户端决定；TOML 客户端使用相同的 `command` 和 `args`。客户端进程应使用与安装时相同的 Windows 用户。

从 MCP 调用 `open_database(path=...)` 即可自动分析。现有数据库优先复用；新建进程默认隐藏初始窗口，返回的 `backend` 为 `gui`。多个客户端通过官方 Nexus 的锁和租约共享实例；最后一个租约释放后，自动启动的承载进程保存数据库并退出。

手动查看和编辑数据库时使用：

```powershell
& 'C:\Program Files\IDA Free 9.4\Start-IDA-Free-With-MCP.ps1' -DatabasePath 'D:\samples\example.i64'
```

此入口隔离 `IDAUSR` 和 Nexus 状态，因此不会加载用户全局目录里版本不匹配的旧 MCP。它仍使用 Free 安装自身的插件目录。MCP 可以发现和连接通过这个入口打开的 GUI；释放租约不会关闭手动打开的 GUI。原来的 `Start-IDA-Free.ps1` 和已经运行的旧 GUI 不会自动切换到这个隔离环境。

## 功能与边界

| 功能 | 行为 |
| --- | --- |
| `reference` | 官方 ida-domain API 文档查询 |
| `list_databases` | 当前 Free 安装隔离注册目录中的数据库 |
| `open_database` | 复用已有实例；自动启动 Free Qt 承载进程 |
| `execute_python` | 官方 IDAPython / ida-domain 代码执行、结果、stdout/stderr |
| `save_database` | 保存重命名、注释、类型等数据库修改 |
| `close_database` | 释放租约；自动承载进程的最后租约会关闭进程；手动 GUI 保持打开 |

已验证新建 x64 PE 数据库和重新打开 `.i64`。自动识别代码包含 x86/x64 PE；其他格式可显式提供 Free 支持的 `load_options.file_type`，或先用 GUI 入口导入、保存，再由 MCP 连接。未宣称验证所有加载器或所有 IDAPython API。

Free 仍可能弹出许可证、PDB、加载器等对话框；Qt 进程的初始隐藏状态不保证后续对话框隐藏。若打开超时，先在 GUI 入口解决对话框并保存数据库。日志位于 `.ida-free-mcp/nexus/logs/`，MCP 会话日志位于 `.ida-free-mcp/logs/sessions/`。`MCPSmoke -Timeout 180` 可延长测试超时。

反编译取决于 Free 自带云反编译器、网络和其授权；本项目没有替换反编译器。测试覆盖反汇编、交叉引用和数据库编辑，不以云反编译成功作为安装判据。

适配有两处与上游内部接口的耦合：为 `ida_nexus.handle.resolve_instance` 注入自定义 spawner，以及用 `NexusSession` 承载 Qt 服务。服务端还修正工具描述和插件检测提示。版本检查拒绝未适配的 MCP/Nexus 版本；升级时应一起更新锁文件、适配和真实集成测试。

## 离线、验证、卸载

```powershell
# 联网机器准备缓存；同时准备 IDAPython 时另运行 -Action Download。
.\Install-IDAPython.ps1 -Action MCPDownload -CacheDir 'D:\ida-cache'
# 将仓库和缓存复制到目标机器。
.\Install-IDAPython.ps1 -Action MCPInstall -IdaDir 'C:\Program Files\IDA Free 9.4' -CacheDir 'D:\ida-cache' -Offline
.\Install-IDAPython.ps1 -Action MCPVerify -IdaDir 'C:\Program Files\IDA Free 9.4'
# 先关闭该 Free 安装的 GUI 和 MCP 客户端/服务端。
.\Install-IDAPython.ps1 -Action MCPUninstall -IdaDir 'C:\Program Files\IDA Free 9.4'
```

安装前先检查文件冲突；逐文件记录所有权及哈希，写入失败可回滚。卸载保留安装前已有且内容相同的文件，遇到用户修改过的受管文件会停止。卸载保留数据库、缓存和测试报告。卸载 IDAPython 前需先卸载 MCP。升级采用关闭进程、卸载、安装的流程，不覆盖用户修改。

## 实测记录

本机 Free `9.4.260915.1d72b8c0`；`ida.exe` 和 `ida.dll` 的 SHA-256 与适配前相同。最初连接现有共享插件时出现协议 `9` / `10` 不匹配；隔离并锁定服务端和插件依赖后恢复。

`MCPSmoke` 使用真实 MCP stdio 客户端，调用全部六个工具；生成一个不会被执行的两函数 PE，验证承载进程路径、内核版本、机器码、函数和调用引用，修改函数名和注释，保存并重新打开核对内容；再验证两个客户端共享一个 Free PID，前一个断开保持另一客户端可用，最后一个断开正常关闭进程。另行启动普通 GUI，确认连接后释放租约会保留窗口，最后只退出测试自身创建的 GUI。每次生成唯一测试目录和结果文件，不能复用旧的成功记录。

真实验证覆盖 IDAPython 外部 Python 3.11.9 及独立 Python 3.13.17 两种环境，MCP 服务端始终使用自己的 3.13.17。独立目录验证离线安装和卸载。CI 只运行安装事务/输入验证单元测试和 PowerShell 语法检查；它不含 IDA 或许可证，也不代表已在另一台实体机器上实测。

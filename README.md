# WormHunter · Windows 蠕虫专杀

一个轻量、开源、可离线运行的 Windows 蠕虫查杀工具：**图形界面 + 实时动态 + Windows 右侧通知中心反馈 + 多线程哈希查杀 + 蠕虫行为启发式 + 持久化清理 + AES 隔离恢复 + 自动更新病毒库**。

> 定位：用于清理已知样本与典型蠕虫持久化/传播行为，不作为免杀、加载器或对抗安全软件的项目。工具本身不隐藏自身、不修改其他安全软件。

## 图形界面（WormHunterUI.exe）

- **一键操作**：快速扫描、全盘扫描、查杀清理、更新病毒库、停止、刷新/恢复隔离区。
- **实时动态**：主列表逐条实时显示时间、级别、类别、动作（已隔离/已清理/已终止）、具体对象、命中规则与说明；顶部统计卡片和进度状态同步刷新。
- **Windows 通知中心反馈**：每次隔离/清理/终止/发现高危项都会通过 Windows Toast 通知推送到屏幕右下角，并保留在右侧“通知中心”里。通知内容包含动作、对象、完整路径、命中规则和关键说明。首次运行会在开始菜单创建带 AppUserModelID 的快捷方式以保证 Toast 在 Windows 10/11 上正常归档。
  - 若系统开启了“请勿打扰/专注”，横幅会被静音，但记录仍会进入右侧通知中心；可在“设置与病毒库 → 打开 Windows 通知设置”中调整。
- **实时防护**：勾选后监控桌面、下载、文档、临时目录、启动目录、AppData/ProgramData 顶层和可移动磁盘；新文件落地后自动检查。默认“实时自动隔离”开启，只隔离高分项，隔离文件可在界面中一键恢复。
- **自动更新病毒库**：默认每 24 小时在后台自动拉取 ClamAV + VirusShare 增量内容，完成后热加载索引；可在设置中改为 6/12 小时、7 天或关闭，也可点击“立即更新”。
- **托盘常驻**：关闭窗口默认最小化到系统托盘，右键托盘可快速扫描/查杀/更新/退出；支持开机自动启动（当前用户）。
- **设置持久化**：保存在 `%LOCALAPPDATA%\WormHunter\settings.ini`。

## 为什么快

- **排序二进制索引 + 二分查找**：病毒库编译成定长、排序的 `md5.bin` / `sha256.bin`；小库整库载入内存，大库使用 `MemoryMappedFile`，不把 700MB+ 索引塞进托管堆。
- **多线程扫描 + 有界队列**：文件枚举与哈希/启发式分离，默认 2–8 线程（`--threads` 可调）。
- **扫描缓存**：`cache.tsv` 记录 `路径 + 大小 + 修改时间 -> MD5/SHA256`，重复扫描只做启发式与查表，不重复读大文件。
- **快速模式**：只检查启动目录、临时目录、桌面/文档/下载中的可执行与可投递类型、AppData/ProgramData 顶层、磁盘根目录、可移动磁盘；全盘模式才遍历所有文件。
- **自测参考**：在索引 4,256,238 条 MD5 的测试库上，本机 quick 模式扫描 1,828 个候选文件 / 568 MB（含注册表、服务、进程等持久化项）约 13 秒；文件扫描阶段约 4.5 秒。

## 病毒库来源

`WormHunter update` 会聚合并去重以下公开哈希源：

| 来源 | 内容 | 说明 |
| --- | --- | --- |
| ClamAV 官方镜像（`packages.microsoft.com/clamav/`，回退 `database.clamav.net`） | `main.cvd` + `daily.cvd` 中的 `.hdb` / `.hsb` / `.mdb` / `.msb` 哈希签名，约 321 万条 | 只提取整文件哈希；不包含 ClamAV 的字节码/逻辑/NDB 引擎 |
| VirusShare | 全量 517 个 MD5 列表（`0–148` 每份 131,072 条，`149+` 每份 65,536 条），合计约 4,360 万条 | 默认全部下载；首次约 1.6 GB 文本，可用 `--vs-limit N` 先取前 N 份 |
| 自定义 | `db/custom-hashes.txt` | 每行 `MD5或SHA256 名称`，支持个人 IOC |

构建后索引去重存储；数据库中同时有 MD5 与 SHA256 两个文件。**公开哈希库不可能覆盖“全网所有病毒”**：未知样本、纯内存/无文件攻击、加壳变种不在哈希覆盖范围内，由启发式规则补充告警。需要更全时，运行 `update` 即会拉取当时可获取的全部列表。

## 检测能力

### 哈希查杀（High，默认自动隔离）

- MD5 / SHA256 命中 ClamAV、VirusShare 或自定义库。

### 蠕虫行为启发式（按分数聚合，默认 ≥3 报告、≥5 自动清理）

- 双扩展名伪装：`invoice.pdf.exe`、`photo.jpg.scr` 等。
- `autorun.inf` 指向可执行文件，且目标位于磁盘根目录/可移动磁盘。
- 磁盘根目录 / 可移动磁盘的隐藏可执行文件、未签名启动目录文件。
- 系统进程名伪装（`svchost.exe` 等出现在非 System32 目录）。
- 脚本使用 `Scripting.FileSystemObject` 枚举磁盘并 `CopyFile/CopyFolder`（典型蠕虫自复制）。
- 脚本/PE 中的 `autorun.inf + CopyFile + GetDriveType/SetFileAttributes` 组合。
- 编码 PowerShell（`-enc` / `FromBase64String`）、`mshta http`、`regsvr32 scriptlet`、`certutil/bitsadmin` 下载。
- 可疑 `.lnk` 快捷方式指向编码命令或远程脚本宿主。
- PE 中的 `CreateRemoteThread + WriteProcessMemory + VirtualAllocEx` 注入 API 组合（中危，需结合其他信号升级）。

### 持久化与驻留项

- `Run` / `RunOnce` / `Policies\Explorer\Run`（HKLM、HKCU，64/32 位视图）。
- `Winlogon\Shell`、`Winlogon\Userinit` 劫持。
- `AppInit_DLLs`、`IFEO\Debugger` 劫持。
- 计划任务（解析 `C:\Windows\System32\Tasks` XML，需要管理员权限）。
- 服务 `ImagePath`（扫描全部服务，临时/用户目录 + 可疑命令行才告警）。
- WMI 事件订阅（`CommandLineEventConsumer`、`ActiveScriptEventConsumer`）。
- 进程命令行（WMI `Win32_Process`）：从临时目录运行、编码 PowerShell、`mshta` 等。

### 清理能力（`clean` / `scan --fix`，只处理 High/高分项）

- 终止高分恶意进程。
- 文件放入隔离区：AES-256-CBC 加密，扩展名 `.qtn`，清单记录原路径、大小、哈希、规则、密钥（便于恢复）。
- 清理注册表启动项、恢复 Winlogon 默认值、删除 IFEO Debugger、清空 AppInit_DLLs。
- 删除计划任务（`schtasks`）、删除服务（`sc delete`）、删除 WMI 消费者及其绑定。
- 载荷被隔离后自动清理孤立的 `autorun.inf`。
- 尝试恢复可移动磁盘上被蠕虫改为隐藏/系统的文件属性。

## 构建

要求：Windows x64、.NET Framework 4.x（系统自带 `csc.exe` 即可，无需安装 SDK）、PowerShell 5+。

```bat
build.bat
```

产物（均无第三方依赖）：
- `dist\WormHunterUI.exe`：图形界面版，双击运行；
- `dist\WormHunter.exe`：命令行版，用于脚本/终端。

GitHub Actions 也会在每次 push 时构建并上传两个 exe 作为 artifact。

也可以直接运行 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

## 使用

日常使用直接双击 **`WormHunterUI.exe`**：首次启动若病毒库为空/过期会自动在后台更新；点击“快速扫描”只检测，点击“查杀清理”自动隔离高分项并清理持久化项，右侧通知中心会逐条显示“已隔离/已清理”的具体对象与规则。

默认数据目录：`%LOCALAPPDATA%\WormHunter`（命令行可用 `--data DIR` 改到任意位置）。建议**右键以管理员身份运行**，否则计划任务、服务、WMI、其他用户目录的清理会被系统拒绝；实时防护与用户目录查杀在普通权限下也可工作。

### 1. 首次更新病毒库

```bat
dist\WormHunter.exe update
```

默认会：
1. 从 Microsoft ClamAV 镜像下载 `main.cvd` / `daily.cvd` 并解析哈希；
2. 读取 VirusShare 列表页，下载全部 MD5 列表（支持断点续传式分片）；
3. 分块排序、去重、归并生成 `db\md5.bin` 与 `db\sha256.bin`。

只想先快速试用（只下 ClamAV + 前 20 份 VirusShare，约 100MB）：

```bat
dist\WormHunter.exe update --vs-limit 20
```

只更新 ClamAV：

```bat
dist\WormHunter.exe update --no-virusshare
```

重新下载并重建：

```bat
dist\WormHunter.exe update --force --jobs 16
```

`update` 选项：

| 选项 | 说明 |
| --- | --- |
| `--clamav` / `--no-clamav` | 启用/禁用 ClamAV 哈希库（默认启用） |
| `--virusshare` / `--no-virusshare` | 启用/禁用 VirusShare 全量列表（默认启用） |
| `--vs-start N` / `--vs-end N` | 只下载指定编号范围 |
| `--vs-limit N` | 只下载前 N 份列表 |
| `--jobs N` | 下载并发数（默认 8；ClamAV 分片连接数下限 4） |
| `--force` | 强制重新下载、重新解析、重新分块 |
| `--no-build` | 只下载原始库，不构建索引 |
| `--data DIR` | 数据目录 |

> 首次全量更新约 1.6GB 文本 + 112MB CVD，构建后索引约 700MB+（MD5）。预留至少 5GB 磁盘空间；构建阶段会额外产生分块与归并临时文件。

### 2. 扫描

```bat
dist\WormHunter.exe scan --quick
dist\WormHunter.exe scan --full
dist\WormHunter.exe scan D:\ --full --json report.json
dist\WormHunter.exe scan C:\Users\Public --aggressive --threads 8
```

常用选项：

| 选项 | 说明 |
| --- | --- |
| `--quick` | 快速模式（默认）：启动项、临时目录、桌面/文档/下载中的候选类型、AppData/ProgramData 顶层、磁盘根目录、可移动磁盘 |
| `--full` | 全盘扫描所有固定/可移动磁盘（跳过 `WinSxS`、回收站、卷信息、数据目录自身） |
| `--fix` | 检测后自动清理（等价 `clean`） |
| `--aggressive` | 降低启发式阈值（默认 3 报告 / 5 清理；激进为 2 报告 / 4 清理，误报会增加） |
| `--threads N` | 并发线程数（默认 `min(8, CPU)`，范围 1–64） |
| `--max-size MB` | 单文件哈希上限（默认 256MB；quick 默认 64MB） |
| `--exclude PATH` | 排除目录/文件，可重复 |
| `--json FILE` | 输出 JSON 报告 |
| `--no-persistence` | 不扫描注册表启动项/服务/任务/WMI/进程 |
| `--no-heuristics` | 只用哈希库，不跑启发式 |
| `--no-cache` | 不读写扫描缓存 |
| `--follow-links` | 跟随目录重解析点（默认不跟随，避免循环） |
| `--data DIR` | 数据目录 |

**默认只检测不删除。** 确认结果后再清理。

### 3. 查杀

```bat
dist\WormHunter.exe clean --quick
dist\WormHunter.exe clean D:\ --full
```

`clean` 只自动处理 Hash 命中或分数 ≥5 的 High 项；中危项保留在报告中供人工判断。清理前建议先跑一次 `scan` 并保留 JSON 报告。

### 4. 隔离区

```bat
dist\WormHunter.exe list-quarantine
dist\WormHunter.exe restore 20261218134202-78c45f65
dist\WormHunter.exe restore all
```

- 每个隔离文件独立 AES-256 密钥（密钥保存在本地 `quarantine\manifest.tsv`）。
- 恢复时若原路径已有同名文件，会写入 `<原名>.restored` 而不是覆盖。
- 隔离区位置：`%LOCALAPPDATA%\WormHunter\quarantine`。

### 5. 自定义哈希与状态

```bat
dist\WormHunter.exe status
dist\WormHunter.exe lookup 44d88612fea8a8f36de82e1278abb02f
```

自定义哈希文件：`%LOCALAPPDATA%\WormHunter\db\custom-hashes.txt`

```text
# 每行：哈希 名称
44d88612fea8a8f36de82e1278abb02f EICAR-Test
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f EICAR-SHA256
```

## 测试

`tests/run-tests.ps1` 会：

1. 用合成夹具验证哈希查杀、双扩展名、`autorun.inf`、VBS 蠕虫自复制启发式；
2. 验证 `clean` 隔离、`restore all` 还原后 SHA256 与原文件一致；
3. 在 `HKCU\...\Run` 写入临时测试值验证检测与清理，结束后自动删除；
4. 需要先构建测试数据目录（见下）。

一次性测试数据准备（ClamAV + 前 8 份 VirusShare）：

```bat
dist\WormHunter.exe update --data .testdata\data --vs-limit 8
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run-tests.ps1
```

测试脚本会把 exe 复制到 `%LOCALAPPDATA%\WormHunterTest` 后运行，避免工作区低完整性标签影响注册表写入测试。测试夹具均为无害合成文件，不包含真实恶意样本。

图形界面与实时防护的手工验收流程：
1. 启动 `WormHunterUI.exe`，确认状态栏显示“实时防护运行中”；
2. 在桌面创建一个隐藏的合成样本（例如 `test.pdf.exe`，内容包含 `autorun.inf CopyFileA GetDriveTypeA SetFileAttributesA` 字符串）；
3. 约 2–4 秒后主列表应实时出现一条“已隔离”，右侧通知中心出现同名通知，内容包含动作、文件路径、命中规则；隔离区计数 +1，可在“隔离区”页恢复。

## 目录结构

```text
wormhunter/
  build.ps1 / build.bat        构建脚本
  src/
    Program.cs                 CLI
    Scanner.cs                 文件枚举、并发扫描、缓存、报告
    SignatureStore.cs          排序哈希索引与查询
    DbBuilder.cs               分块排序归并、CVD 解析
    Updater.cs                 下载、更新、状态
    Heuristics.cs              蠕虫行为启发式
    Persistence.cs             启动项/服务/计划任务/WMI/进程
    Cleaner.cs                 清理与恢复
    Quarantine.cs              AES 隔离区
    MainForm.cs                WinForms 主界面、实时防护、托盘、设置
    ToastNotifier.cs           Windows 10/11 Toast 通知（AppUserModelID + WinRT）
    Settings.cs                自动更新/实时防护/托盘设置持久化
    Common.cs                  模型与工具
  tests/run-tests.ps1          端到端测试
  .github/workflows/build.yml  CI 构建
  db/README.md                 数据库目录说明
```

## 已知边界

- 实时防护基于 `FileSystemWatcher`，不是内核 minifilter，无法拦截已在执行前的每一次写入或内存注入；全盘查杀按需执行。
- 不解压压缩包、不模拟 Office 宏、不实现 ClamAV 逻辑/NDB/YARA 引擎。
- Windows 10/11 的“请勿打扰/专注”会静音通知横幅；通知仍会归档到右侧通知中心。若通知中心完全关闭，界面主列表和托盘提示仍然可见。
- 纯哈希对加壳、改一个字节的变种无效；启发式会有误报，默认高阈值 + 隔离区可逆。
- 计划任务/服务/WMI 清理需要管理员权限；非管理员时这些项会显示清理失败或跳过。
- 不处理 Bootkit / 已在运行的内核级恶意驱动。

## License

MIT

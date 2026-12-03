# Zero v0.3.0

本次发布合并了 13 个功能与修复 PR（#27、#28、#30–#40），在多容器内存镜像、YARA 规则库与扫描、Linux/Windows 精准栈展开、恶意内存降噪关联、云原生容器与离线 LSASS 取证、以及交互式终端体验上实现全面升级。

## 容器与镜像格式

- **Linux `makedumpfile`/`kdump` 原生支持**：完整解析压缩 kdump（v1–v6，含 32/64 位与大小端），支持 zlib / LZO / Zstd / Snappy 页面解压、过滤零页与排除空洞区分，以及从 `kdump_sub_header` 提取 `VMCOREINFO`（#34）。
- **AFF4 取证容器原生支持**：支持标准 AFF4 ZIP 容器、Turtle RDF 元数据解析、Bevy 分块索引（含 Zstd / Deflate / Snappy / Stored）与 `aff4:Map` / `aff4:Zero` 稀疏映射，内置解压缩与映射放大防 DoS 上限及扫描断路器诊断（#34）。

## Linux 符号生成、分页与调用栈

- **GNU Build-ID 与官方 HTTPS `debuginfod`**：从内核镜像与 ELF core `PT_NOTE` 自动提取 GNU Build-ID；`symbols-generate --debuginfod` 支持经官方 HTTPS 白名单或宿主 `DEBUGINFOD_URLS` 拉取并校验调试符号（#37）。
- **实验性纯 Rust DWARF 转换后端**：`symbols-generate --converter native-dwarf` 提供不依赖 Go / `dwarf2json` 的纯 Rust DWARF→ISF 后端（默认保持 `dwarf2json`）（#37）。
- **5 级页表（LA57）与 Split BTF 解析基础**：支持 x86_64 LA57 5 级页表发现与翻译，并在 `src/prepare/btf.rs` 新增内核模块 Split BTF 与多维数组解析/转换基础；`--from-image` 当前面向 x86_64 镜像（ARM64 或无 BTF 镜像自动校验复用精确本地 ISF）（#37）。
- **ORC 栈展开（`linux.callstack` / `linux.pscallstack`）**：新增 Linux 内核 ORC（v1 / v2 / 5.15+）栈展开表解析，结合帧指针提升内核/任务调用栈准确性（#37）。

## Windows 跨架构栈展开、恶意内存降噪与 PE 重建

- **`windows.callstack` 纯 Rust 跨架构栈展开**：支持 x86 / x64 / ARM64 完整/位图崩溃转储（解析 `DUMP_HEADER` 故障上下文）、内核 triage 转储、用户态 minidump 与常规镜像活动线程调用栈还原；x64 解析 `.pdata` `RUNTIME_FUNCTION` / `UNWIND_INFO`（含 `UNW_FLAG_CHAININFO`），ARM64 解析打包/扩展 `.xdata`，缺页或无展开信息时安全回退帧指针与有界栈扫描；支持 `--pids` 与 `--tid` 筛选（#38）。
- **`windows.findevil` 与 FindEvil / Moneta 风险关联**：融合 PE-sieve 内存映像比对与 Moneta 良性模式降噪分级（CLR/JIT/CFG/系统转发/模块内 trampoline 显式降级且不丢弃原始证据），覆盖 `HOLLOWED`、`PE_HDR_MOD`、`MOD_STOMPING`、`PEB_UNLINKED`、`IMPLANTED_PE`、`SHELLCODE`、`IAT_HOOK`、`INLINE_HOOK`、`ETW_PATCH`、`SUSPICIOUS_THREAD`；`zero triage` 与 `zero dossier` 同步引入跨插件、双维度（进程/模块实体）风险评分（#39）。
- **PE 重建转储（`--pe-layout realign|unmap`）**：`pe` / `dll` / `module` 转储支持 `realign`（VA=Raw）与 `unmap`（紧凑 FileAlignment）重建，自动修正 ImageBase、清零 CheckSum 与失效签名目录，并在 `kernel_identity.pe_reconstruction` 精确记录补零缺页区间（#39）。

## 云原生容器与离线 LSASS 取证

- **`linux.containers` 云原生容器上下文**：读取进程 6 类命名空间、cgroup v1/v2 路径、OverlayFS 挂载与高危能力位，识别 Docker / containerd / CRI-O / Podman / LXC 与 Kubernetes Pod UID / Container ID，按容器聚合摘要并输出待复核隔离异常线索（支持 `--pid` / `--pids`）（#36）。
- **`windows.lsass` 离线凭据与密钥结构取证**：基于声明式构建/架构布局表（覆盖 NT6+ x86/x64，未知构建明确拒猜）与精确模块 PDB/ISF 解析 MSV / WDigest / Kerberos / TSPkg / DPAPI 结构，检测 PPL 保护与 Credential Guard；默认返回脱敏摘要视图，仅在显式传入 `--reveal-secrets`（MCP `reveal_secrets: true`）时输出完整解密凭据，且结果永不写入磁盘缓存或快照磁盘溢出（#36）。

## 深度取证能力升级

- 全面增强 Windows 与 Linux 核心取证插件（#40）：
  - **Windows**：`handles` 还原注册表 Key 完整路径与 `\Device\` 文件前缀；`dumpfiles` 支持 `SharedCacheMap` / 多级 VACB 树、`--physaddr`、`--address` 与 `--name`/`--ignore-case`；`malfind` 过滤空 VAD、检测脏页 RX 并为 WOW64 切换 32 位反汇编；`etwpatch` 扩展至 `ntdll` + `advapi32` 共 9 函数并解析转发桩与 IAT 跳转；`processghosting` 增加 VAD 级删除标记检查；`suspicious_threads` 检测次级 `.exe` 映射；`pstree` 扩展 13 列并保留筛选血缘；`printkey` 支持省略 `--hive` 遍历全部已验证 hive；`consoles` 增加 `ScreenText` 列；`netscan`/`netstat` 新增 `--include-corrupt`；`timeliner` 新增 `--plugin-filter` 并纳入更多时间源；23+ Windows 进程插件统一支持 `--pids` 批量筛选。
  - **Linux**：`pagecache.files` / `recover_fs` 新增 `--tmpfs-only` 与 `--archive` 流式 `.tar.gz` 归档；`check_syscall` 在 x86_64 下同步检查 `ia32_sys_call_table`；`timeliner` 支持 `--plugin-filter`；`process_spoofing` 支持 `--pids`。

## YARA 规则库与扫描增强

- **项目 YARA 规则库**：新增跨 CLI（`zero yara`）、TUI（`4` 规则页）与 MCP（`zero_yara_library_*`）共享的本地规则集管理、异步编译校验、递归 `include` 指纹跟踪与规则变更提示（#30、#31、#32）。
- **规则变量、标签筛选与元信息**：支持 `--yara-var` / `yara_vars` 外部全局变量、`--yara-tag` / `yara_tags` 标签过滤、`linux.vmayarascan` / `windows.vadyarascan` 多 PID 扫描，并在 `kernel_identity.yara_rule_metadata` 与 TUI 行详情中附带命中规则的 `tags` 与 `meta`（#33）。

## 交互式终端与内存检查器

- **VisiData 式频次聚合与复合筛选**：分析页结果表支持按列频次统计弹窗（`F`，支持 `Enter` 下钻 `列:=值` 与 `!` 排除）及无拷贝复合列筛选表达式（`列:值`、`列:=值`、`!排除`、引号含空格值）（#35）。
- **pwndbg 式 Telescope 指针链检查器**：`zero inspect` 与 TUI 内存检查器（`x`）新增 `telescope` 视图（有界递归解引用，自动标注符号/VMA/VAD/字符串/反汇编，支持防环与缺页保护），并新增前进/后退跳转面包屑与结构体字段-Hex 字节联动高亮（#35）。
- **界面优化与修复**：按插件族分组优化插件菜单并展示 Windows GUI 插件（#28）；修复选择符号期间切换插件后重试结果标签错配问题（#27，closes #26）。
- **引擎版本**：全量升级至 `0.3.0-native-140`（192 个注册插件入口：Linux 85、Windows 107）；因新增列与结果字段，升级后首次分析会自动重新计算并刷新缓存。

## 安装

提供 Linux x86_64、Linux ARM64 和 macOS ARM64 归档。下载对应归档及 `SHA256SUMS`，校验后解压运行。

[使用指南](https://github.com/Sunmedalia/Zero/blob/v0.3.0/docs/usage.md) · [界面说明](https://github.com/Sunmedalia/Zero/blob/v0.3.0/docs/tui.md) · [兼容矩阵](https://github.com/Sunmedalia/Zero/blob/v0.3.0/docs/compatibility.md)

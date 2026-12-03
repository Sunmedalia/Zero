<div align="center">

# Zero

**本地内存取证工作台，原生 Rust 实现。**

Linux / Windows 多容器内存镜像 · 精确符号匹配与离线生成 · TUI / CLI / MCP

[![CI](https://github.com/Sunmedalia/Zero/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Sunmedalia/Zero/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Sunmedalia/Zero?sort=semver&color=82b4e8)](https://github.com/Sunmedalia/Zero/releases/latest)
![Rust 2024](https://img.shields.io/badge/Rust-2024-dea584?logo=rust)
![Linux | macOS](https://img.shields.io/badge/host-Linux%20%7C%20macOS-97a6b8)

[下载](https://github.com/Sunmedalia/Zero/releases/latest) · [核心能力](#核心能力) · [快速开始](#快速开始) · [终端界面](#终端界面) · [使用指南](docs/usage.md) · [兼容矩阵](docs/compatibility.md) · [MCP](docs/mcp.md)

<img src="docs/assets/analysis.svg" alt="Zero 分析工作台：Debian 3.2 样本的进程树、插件标签与单行操作栏" width="100%">

</div>

Zero 从本地内存镜像恢复进程、调用栈、模块、容器上下文、文件、网络连接、注册表、凭据与恶意内存线索。单个原生可执行文件同时提供支持鼠标与快捷键的终端界面（TUI）、适合脚本编排的命令行（CLI），以及供 AI 代理调用的只读 stdio MCP 服务——运行分析无需 Python、Volatility、Node 或外部 HTTP 服务。

## 为什么使用 Zero

| 能力 | 设计原则与行为 |
| --- | --- |
| **精确符号匹配** | Linux 按完整内核 banner 或 GNU Build-ID 匹配精确 ISF；Windows 按模块 PDB GUID / Age 匹配。找不到精确符号时明确提示，绝不用相近版本猜测偏移。 |
| **保留分析边界** | 缺页、布局未验证、链表损坏或上限截断时保留已恢复前缀与结构化诊断，并与完整结果分池缓存；部分结果中的未命中绝不作为排除依据。 |
| **只读与敏感隔离** | 镜像与规则源文件始终只读；`--offline` 严格禁止一切网络请求；在线模式仅查询与下载符号，绝不上传镜像。`windows.lsass` 默认输出脱敏摘要且永不写入磁盘分析缓存。 |
| **全栈取证覆盖** | **192 个注册插件入口**（Linux 85 个、Windows 107 个，含转储与兼容别名），覆盖容器格式、YARA-X 规则库、跨架构栈展开、FindEvil 异常降噪、云原生容器与离线 LSASS 分析。 |
| **高密度交互与自动化** | VisiData 式频次聚合与复合列筛选、pwndbg 式 Telescope 指针链检查器、进程全景档案与初筛剧本；CLI 导出 CSV / JSON / bodyfile / SHA256 清单，**17 个 MCP 工具**支持快照分页与取消。 |

## 核心能力

### 1. 多容器内存镜像解析
- **原生容器**：RAW、LiME（含未压缩 AVML 与 **AVML Snappy v2**）、**Linux `makedumpfile`/`kdump`**（zlib / LZO / Zstd / Snappy 压缩页、过滤零页与 VMCOREINFO）、**AFF4**（ZIP + Turtle + Bevy + Map 稀疏/零段）、**QEMU/KVM ELF core**（含 VMCOREINFO 与 GNU Build-ID）、**VMware `.vmem` + `.vmsn`/`.vmss`/`.vmsst`**、Windows Complete / Bitmap / Kernel Triage / User-mode Minidump、已识别布局的 Windows 休眠文件。
- **压缩镜像**：自动识别 `.gz`、`.zst`、`.xz`（流式解压缓存上限 256 GiB，支持中途取消与自动修复）。

### 2. 精确符号匹配与离线生成
- **Linux 多源符号**：本地 ISF（`.json` / `.json.xz` / `.zip`）、[volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols) 远程索引、**GNU Build-ID + 官方 HTTPS `debuginfod`**、Ubuntu / Debian / Kali 官方调试包自动查找，以及**无网络从 x86_64 镜像内置 BTF + kallsyms + VMCOREINFO 生成**（`--from-image`，并内置库级 Split BTF 解析基础；ARM64 或无 BTF 镜像自动校验复用精确本地 ISF）。
- **纯 Rust DWARF 后端**：`symbols-generate` 默认使用 `dwarf2json`，另提供实验性纯 Rust 转换后端 `--converter native-dwarf`（无需 Go）。
- **Windows 精确符号**：按内核／模块 RSDS PDB GUID 与 Age 自动从 Microsoft 符号服务器或 Volatility 官方符号包按需获取并本地转换。

### 3. 深度取证、栈展开与威胁初筛
- **跨架构精确调用栈展开**：
  - `windows.callstack`：纯 Rust 实现 x86 / x64 / ARM64 调用栈展开（解析 PE `.pdata`/`.xdata` `UNWIND_INFO`、帧指针链与有界栈扫描，支持崩溃转储 `DUMP_HEADER` 故障上下文、triage/minidump 与活动线程，`--pids` / `--tid` 筛选）；
  - `linux.callstack`（`linux.pscallstack`）：支持内核 ORC（v1 / v2 / 5.15+）与帧指针展开，支持 x86_64 5 级页表（LA57）。
- **FindEvil / PE-sieve / Moneta 风格恶意内存线索**：`windows.findevil` 检测镂空（`HOLLOWED`）、PE 头篡改、模块踩踏、PEB 摘链、内嵌 PE / Shellcode、IAT/Inline Hook 与 ETW 补丁，结合 Moneta 良性模式（CLR/JIT/CFG/系统转发等）显式分级降噪且不静默丢弃证据；`zero dump --pe-layout realign|unmap` 支持 PE 重建转储并记录缺页补零区间。
- **实体全景与初筛关联**：`zero dossier --pid <PID>` 与 `zero triage` 跨插件聚合进程实体、模块实体与内核异常线索，按多维信号加权排序并保留各插件覆盖完整性。
- **云原生容器与离线凭据取证**：
  - `linux.containers`：提取 6 类命名空间、cgroup v1/v2、OverlayFS 挂载与高危能力位，识别 Docker / containerd / CRI-O / Podman / LXC / Kubernetes Pod，输出待复核隔离异常线索；
  - `windows.lsass`：基于声明式版本布局表与精确模块 PDB/ISF 解析 MSV / WDigest / Kerberos / TSPkg / DPAPI 凭据结构，默认脱敏摘要视图，`--reveal-secrets` 显式输出完整解密内容。
- **深度取证增强**：`windows.handles` 完整注册表键路径还原、`windows.dumpfiles` 支持 `SharedCacheMap` / 多级 VACB 树与 `--physaddr`、`windows.etwpatch` 覆盖 `ntdll` + `advapi32` 共 9 函数与转发桩识别、`windows.malfind` 脏页 RX 与 WOW64 反汇编、`linux.pagecache.recover_fs` 支持 `--tmpfs-only` 与 `--archive` 流式打包，以及 23+ Windows 进程插件统一支持 `--pids` 批量筛选。

### 4. 纯 Rust YARA-X 引擎与项目规则库
- 内置纯 Rust `yara-x`（支持 `pe`、`elf`、`math`、`hash`、`string`、`time` 模块，零外部动态库依赖），覆盖物理整镜像扫描（`linux.yarascan` / `windows.yarascan`）与进程 VMA / VAD 多 PID 扫描（`linux.vmayarascan` / `windows.vadyarascan`）。
- 支持外部全局变量（`--yara-var`）、标签筛选（`--yara-tag`）与命中规则元信息（`tags` / `meta`）附带。
- 跨 TUI（`4` 规则页）、CLI（`zero yara`）与 MCP（`zero_yara_library_*`）共享本地规则库，自动跟踪递归 `include` 文件指纹并在规则变更时提示刷新。

### 5. VisiData 式交互表格与 pwndbg 式内存检查器
- **交互式表格分析**：支持无拷贝复合列筛选（`列:子串`、`列:=精确值`、`!排除`、引号含空格值）、`F` 键 VisiData 风格列频次分布聚合与一键下钻/排除、表头拖拽列宽与结果多标签页。
- **只读内存检查器（`zero inspect` / TUI `x`）**：集成 Hex/ASCII、ISF/PDB 结构体字段解码与字节联动高亮、Capstone 反汇编，以及 **pwndbg 风格 Telescope 有界递归指针链展开**（自动标注符号、VMA/VAD 权限、路径、字符串与反汇编，带前进/后退跳转面包屑）。

## 安装

从 [Releases](https://github.com/Sunmedalia/Zero/releases/latest) 下载对应平台归档与 `SHA256SUMS`，校验后解压即可直接运行 `zero`，无需安装运行时或界面依赖。

| 宿主平台 | 归档目标标识 |
| --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` |
| macOS Apple Silicon | `aarch64-apple-darwin` |

Linux 发布包在 Ubuntu 24.04 上构建，需兼容的 glibc。宿主平台与被分析镜像的系统相互独立，镜像兼容覆盖情况见[兼容矩阵](docs/compatibility.md)。

符号下载与包解压均使用内置纯 Rust 实现；仅在使用默认 `dwarf2json` 自动生成 Linux 符号时才需要宿主具备 `git` 和 `go`（可运行 `zero doctor` 检查，或使用 `--from-image` / `--converter native-dwarf` 无 Go 路径）。

以 Linux x86_64 的 `v0.3.0` 为例，在下载目录执行：

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar xzf zero-0.3.0-x86_64-unknown-linux-gnu.tar.gz
cd zero-0.3.0-x86_64-unknown-linux-gnu
./zero
```

macOS 可使用 `shasum -a 256 <归档文件名>` 核对 `SHA256SUMS` 中对应摘要后解压运行。

<details>
<summary>从源码构建</summary>

安装仓库 [rust-toolchain.toml](rust-toolchain.toml) 指定的 Rust 工具链后：

```sh
PCRE2_SYS_STATIC=1 cargo build --release --locked
./target/release/zero
```

完整构建依赖、检查项与发布流程见[开发说明](docs/development.md)。

</details>

## 快速开始

### 在终端中开始分析

```sh
# 打开资源库（镜像、本地符号库、远程索引与规则库）
zero

# 或直接打开指定镜像的分析工作台
zero --image images/memory.raw --symbols symbols/kernel.json.xz
```

1. 在资源库（`1`）的“镜像”页导入文件，按 `Space` 选用，或按 `Enter` 选用并进入分析。
2. Zero 自动校验 SHA256、识别 Linux / Windows 容器与内核，并匹配本地精确符号；缺少符号时可按 `M` 在线匹配或 `F8` 生成符号。
3. 进入分析页（`2`），点击插件或按 `Enter` 运行；按 `/` 复合筛选、`F` 看列频次分布、`E` 看进程全景档案、`T` 跑初筛剧本、`x` 进内存检查器与 Telescope、`J` 做离线内核诊断、`v` 看诊断、`d` 看行详情。

> 镜像与符号文件需自行准备，发布包不附带样本。

### 用于脚本编排与 AI 工具（CLI & MCP）

```sh
# 1. 离线运行插件并导出 JSON（支持 --pids 批量筛选）
zero --offline analyze --image /evidence/memory.raw \
  --symbols /evidence/kernel.json.xz --plugin linux.containers --pids 1,42 --output exports/containers.json

# 2. 精确符号发现：下载匹配符号 / 通过 debuginfod 拉取 / 直接从镜像 BTF+kallsyms 离线生成
zero symbols --image /evidence/memory.raw --download
zero symbols-generate --image /evidence/vmcore.kdump --debuginfod --converter native-dwarf
zero --offline symbols-generate --image /evidence/memory.lime --from-image

# 3. Windows 深度恶意线索检测、精准调用栈展开与离线 LSASS 摘要分析
zero --offline analyze --image /evidence/win.dmp --symbols /evidence/ntkrnlmp.json \
  --plugin windows.findevil --output exports/findevil.json
zero --offline analyze --image /evidence/crash.dmp --symbols /evidence/ntkrnlmp.json \
  --plugin windows.callstack --output exports/callstack.json
zero --offline analyze --image /evidence/win.raw --symbols /evidence/ntkrnlmp.json \
  --plugin windows.lsass --output exports/lsass-summary.json

# 4. 应急初筛剧本、进程全景档案与 pwndbg 风格 Telescope 内存检查
zero --offline triage --image /evidence/win.raw --symbols /evidence/ntkrnlmp.json --output exports/triage.json
zero --offline dossier --image /evidence/win.raw --symbols /evidence/ntkrnlmp.json --pid 2440 --output exports/dossier.json
zero --offline inspect --image /evidence/memory.raw --symbols /evidence/kernel.json.xz \
  --space kernel --symbol init_task --telescope --telescope-depth 6

# 5. YARA 规则库管理与带变量/标签过滤的扫描
zero yara add malware /rules/malware.yar && zero yara check
zero --offline analyze --image /evidence/win.raw --plugin windows.yarascan \
  --yara-set malware --yara-tag c2 --yara-var env=prod --output exports/yara.json

# 6. PE 重建转储（realign / unmap）与进程取证导出（含 SHA256 清单）
zero --offline dump --image /evidence/win.raw --symbols /evidence/ntkrnlmp.json \
  --mode pe --pid 2440 --pe-layout realign --dump-dir exports/pe --output exports/pe-manifest.json

# 7. 启动 stdio MCP 服务（提供 17 个只读分析、规则库、诊断与转储工具）
zero mcp
```

完整 CLI 参数见 `zero --help` 与各子命令 `--help`；MCP 客户端配置与 17 个工具契约见 [MCP 文档](docs/mcp.md)。

## 终端界面

底部操作栏始终保持单行：宽屏展示完整按钮，窄屏优先保留高频操作并把其余收纳进“更多 `?`”。插件列表可收起，结果、频次表与详情均可展开为独立标签页。

| 操作 | 快捷键 / 交互 |
| --- | --- |
| 切换资源库 / 分析 / 缓存 / 规则库 | `1` / `2` / `3` / `4`（兼容 F2–F4） |
| 复合筛选当前区 / 命令面板 | `/` / `?` 或 `Ctrl+P` |
| VisiData 频次聚合表 / 拖拽列宽 | `F`（弹窗内 `Enter` 下钻、`!` 排除）/ 拖动表头分隔线 |
| 进程全景档案 / 应急初筛 / 内存检查器 | `E` / `T` / `x`（内含 `1` Hex、`2` 结构体、`3` 反汇编、`4` Telescope） |
| 插件参数 / 证据转储 / 内核诊断 | `P` / `D` / `J` |
| 查看分析诊断 / 当前行详情 | `v` / `d` |
| 复制详情全文 / 展开为独立标签页 | `c` / 右上角 `⤢` 或 `t` |
| 切换 / 关闭结果标签 / 收起插件栏 | `Ctrl+PgUp`、`Ctrl+PgDn` / `Ctrl+W` / `B`（或 `<<`·`>>`） |
| 设置与主题 / 全部快捷键 / 退出 | `,` / `H` / `q`（`Enter` 确认、`Ctrl+C` 立即退出） |

内置石板、纸白、Solarized、荧光绿、高对比、暮紫 6 套主题及跟随终端背景的 `auto` 模式；详情复制优先调用系统剪贴板，远程终端回退至 OSC 52。

<table>
  <tr>
    <td width="50%"><img src="docs/assets/assets.svg" alt="资源库：镜像列表与底部单行操作栏"><br><sub><b>资源库</b> · 管理镜像、本地符号库与远程索引</sub></td>
    <td width="50%"><img src="docs/assets/rules.svg" alt="规则库：本地 YARA 规则集登记、启用与编译校验"><br><sub><b>YARA 规则库</b> · 本地规则集管理、校验与变更追踪</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/sockstat.svg" alt="sockstat：按进程查看 Unix、TCP 与 UDP socket"><br><sub><b>网络线索</b> · 查看进程 FD 引用的 socket</sub></td>
    <td width="50%"><img src="docs/assets/kernel-diagnostics.svg" alt="内核诊断：镜像格式、banner 与页表校验报告"><br><sub><b>离线内核诊断</b> · 校验镜像区段、banner 与页表证据</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/theme-light.svg" alt="纸白主题的 lsmod 模块结果"><br><sub><b>纸白主题</b> · 浅色终端中的模块分析</sub></td>
    <td width="50%"><img src="docs/assets/theme-dusk.svg" alt="暮紫主题的 lsmod 模块结果"><br><sub><b>暮紫主题</b> · 柔和的深色工作台</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/details.svg" alt="结果详情弹窗：模块字段、复制按钮与对角放大按钮"><br><sub><b>结果详情</b> · 复制文本或展开为独立标签页</sub></td>
    <td width="50%"><img src="docs/assets/cache.svg" alt="缓存管理：按镜像分组的分析记录"><br><sub><b>缓存管理</b> · 分组清理与导出记录回看</sub></td>
  </tr>
</table>

<sub>截图通过 <code>make screenshots</code> 分析本地公开 Debian 3.2 样本生成，复用真实 TUI 状态机与终端 Buffer。</sub>

## 支持范围与验证边界

| 维度 | 当前覆盖与已验证边界 |
| --- | --- |
| **镜像与容器** | RAW、LiME（含 AVML / AVML Snappy v2）、Linux `kdump`（zlib/LZO/Zstd/Snappy）、AFF4（ZIP/Turtle/Bevy/Map）、QEMU ELF core、VMware `.vmem`+快照、Windows crash/bitmap/triage/minidump、已识别布局休眠文件、`.gz`/`.zst`/`.xz` |
| **符号格式与来源** | ISF JSON / JSON.XZ / ZIP；本地库、[volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols)、Microsoft PDB、Volatility 官方 Windows 符号包、官方 HTTPS `debuginfod`、Ubuntu/Debian/Kali 官方调试包、x86_64 镜像内置 BTF + kallsyms（含库级 Split BTF 解析基础）、`dwarf2json` 与实验性 `native-dwarf` |
| **Linux 架构** | x86_64 4 级 / 5 级（LA57）页表（含 KASLR）、ARM64 4 KiB 页（39 / 48-bit VA）；实机验收覆盖 Debian 3.2、Debian 13 6.12 与 Kali 6.8.11 ARM64；Linux32/PAE 仅含内部参考测试，公开入口保持关闭 |
| **Windows 覆盖** | Server 2003 至 Windows 11 / Server 2025（x86 / x64 / ARM64，逐构建逐插件实机与合成证据见[兼容矩阵](docs/compatibility.md)）。`windows.callstack`、`windows.findevil` 与 `windows.lsass`（NT6+ x86/x64 声明式布局）当前已通过完整合成回归测试，真实样本结果请结合 `complete` 与诊断字段复核 |
| **取证口径** | 恶意检测（`findevil`/`malfind`/`etwpatch` 等）与容器异常（`linux.containers`）均输出**待人工复核的结构线索**，不直接作自动化恶意定论；休眠文件与压缩 store 部分路径、LA57 与原生 DWARF 转换后端仍以合成验证为主 |

<details>
<summary>关于从镜像内置 BTF + kallsyms 生成符号（<code>--from-image</code>）</summary>

启用 `CONFIG_DEBUG_INFO_BTF` 与 `CONFIG_KALLSYMS_ALL` 的 Linux x86_64 镜像可直接通过 `zero --offline symbols-generate --image <IMG> --from-image`（TUI `F8`）生成本地 ISF：结构与枚举取自内置 BTF，符号地址取自内存核心 kallsyms，KASLR 偏移取自一致的 VMCOREINFO，且须通过完整页表校验才会保存。ARM64 或缺少前置条件的镜像不会猜测类型，而是明确提示并仅校验复用精确本地 ISF；内核模块 Split BTF 解析与转换基础位于 `src/prepare/btf.rs`，尚未接入 `--from-image` 模块类型合并。由于 BTF 仅记录 per-cpu 全局变量类型，依赖其他全局变量类型的插件（如 `check_syscall`、`check_afinfo`、`boottime`、模块 taint 列）会明确报告不支持或部分结果而不猜测；元数据 `metadata.zero.source = "image"` 标明来源。在 Debian 13 `6.12.74+deb13+1-cloud-amd64` 实机镜像上与官方调试 ELF 的 `dwarf2json` 对比：149,228 个符号地址全部一致，8,701 个具名结构中 8,691 个完全一致，56 个 Linux 插件中 50 个输出逐行一致。

</details>

Volatility 3 差分对照固定为 **v2.28.2**：当前登记 **162 个通过案例**（其中 5 个限定记录范围），**完整插件合同为 0/135**（单项案例通过不代表整个插件已全面对齐）。完整证据与未完成项见 [Volatility 对齐进度](docs/volatility-parity.md)。

## 文档与开发

| 文档 | 内容 |
| --- | --- |
| [使用指南](docs/usage.md) | 界面、CLI、插件字段、容器与凭据取证、缓存与验收基线 |
| [兼容矩阵](docs/compatibility.md) | Windows 全部目标 × 架构 × 插件的实机与合成验收证据 |
| [Volatility 对齐进度](docs/volatility-parity.md) | 固定参考版本、差分用例与未完成项 |
| [MCP 文档](docs/mcp.md) | 17 个 MCP 工具契约、客户端配置、结果快照分页与取消 |
| [终端界面架构](docs/tui.md) | 4 页面架构、频次表、Telescope、规则页、主题与 GitHub 下载代理 |
| [开发与发布](docs/development.md) | 构建、检查、资源预算、CI、截图与发布流程 |
| [性能测量](docs/performance.md) | 可复现的性能基准与优化记录 |
| [Agent Skill](.agents/skills/zero-forensics/SKILL.md) | AI 代理取证工作流说明与[调用示例](.agents/skills/zero-forensics/references/calls.md) |

```sh
make check        # 格式、Clippy、全套测试、兼容矩阵与参考审计、release 构建
make ui-test      # 单独运行 Rust TUI 单元测试
make acceptance windows-acceptance tui-acceptance  # 需要本地真实样本
```

CI 在 Linux x86_64 / ARM64 与 macOS ARM64 上执行 `make check`、发布包空 PATH / PTY 启动验证及 `cargo-deny` 供应链审计。推送 `v*` 标签后，全部目标与审计通过即自动发布归档与 `SHA256SUMS`（当前不提供 macOS Intel 发布包）。

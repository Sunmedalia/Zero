# YARA 内存扫描与规则库实施计划

目标：在现有原生 Rust `yara-x` 引擎、物理/用户态四插件（`linux.yarascan`、`windows.yarascan`、`linux.vmayarascan`、`windows.vadyarascan`）以及 CLI／MCP／TUI 规则库管理闭环的基础上，按优先级分阶段补齐定向扫描效率、规则元信息、外部变量、编译复用、多核扫描加速、取证联动与规则库精细治理能力。

## 设计约束与不变量

- **兼容契约**：保留现有 4 列（物理扫描）与 9 列（VMA/VAD 扫描）核心结果表结构、既有错误语义、缓存键隔离与 Python parity 约束，不引入运行时外部工具依赖。
- **确定性与有界资源**：扫描结果保持确定性排序与跨块去重语义；严格遵守取消信号（`Job`）、命中上限（`HIT_LIMIT`）、单进程读取预算与规则文件体积／深度限制。
- **安全边界**：
  - 规则库路径与 `include` 延续 `cap_std` 无符号链接跟踪、单硬链接校验与防路径穿越约束；
  - 鉴于 `yara_x::Rules::deserialize` 反序列化预编译字节码存在不可信磁盘文件篡改风险，**编译复用采用进程内有界 LRU 缓存**而非直接信任磁盘二进制反序列化；
  - TUI 展示来自不受信任 `.yar` 文件的元信息、标签与编译诊断前必须经过控制字符转义（`escaped`）。

---

## 分阶段计划

### Phase 1（P0）：定向扫描短板与检查器跳转修复

聚焦当前影响日常排查效率与交互准确性的四处直接短板：

1. **`linux.vmayarascan` 前置 PID 过滤与缓存键对齐**
   - `Linux::vma_yara_scan` 接收 `options`，在遍历进程读取 VMA 前按 `options.pid` 与 `options.pids` 过滤目标进程，避免指定 PID 时仍全量扫描系统所有进程；
   - Linux 会话缓存键纳入 `pid` 与 `pids`，避免不同 PID 条件命中错误缓存。
2. **双平台 VMA/VAD YARA 扫描支持多 PID 列表（`--pids`）**
   - 将 `Plugin::Vmayarascan` 与 `Plugin::WinVadyarascan` 纳入 `Plugin::accepts_pid_list()`；
   - `Windows::run_with_yara` 统一按 `options.pid ∪ options.pids` 过滤进程；
   - 对齐 CLI、MCP `zero_analyze` schema 描述及 TUI 参数表单（字段 `2` 显示 PID 列表提示并支持逗号／空格分隔）。
3. **Linux VMA YARA 扫描接入稀疏页表跳过**
   - 为 `image::VirtualMemory` 实现保守的 `absent_end(va, limit)` 页表空洞跳过提示（覆盖 x86_64 四级页表、ARM64 39/48 位页表及 Linux32/PAE 非存在表项），仅在明确遇到非存在页表项时跳过对应对齐区间，保留非零/异常表项交由正常读路径报告；
   - `Linux::vma_yara_scan` 切换至 `yara::scan_region_sparse_with_scanner`，对齐 Windows VAD 稀疏扫描效率。
4. **修复 YARA 命中行跳转 Memory Inspector 的默认地址**
   - 在 `dossier::extract_inspect_target` 中对 `linux.vmayarascan` 与 `windows.vadyarascan` 优先提取精确命中列 `Address`，而非 VMA/VAD 起始列 `Start`；不影响 `maps`、`malfind`、`vadinfo` 等其他插件的既有列优先级。

### Phase 2（P1）：规则元信息、外部变量、编译缓存与并行加速

面向社区规则集（如 YARA-Forge、Signature-Base）实战与大内存镜像扫描：

5. **规则 `tags` 与 `meta` 保留、标签筛选与三端展示**
   - 在 `YaraSpec` 后处理中提取实际命中规则的 `tags`（`Vec<String>`）与 `meta`（保留整数、浮点、布尔、字符串、非 UTF-8 字节与重复键），写入 `Results.kernel_identity["yara_rule_metadata"]`（覆盖 4 个插件、JSON 导出、结果缓存与 MCP 响应）；
   - 保持 4 列 / 9 列核心表结构不变；
   - TUI 行详情面板与详情弹窗（`detail_text`）对 YARA 命中行自动附带该规则的 `Tags` 与 `Meta`（经 `escaped` 转义）；
   - 支持可选的 `--yara-tag`（CLI 支持逗号分隔或重复指定）/ `yara_tags`（MCP 数组）按规则标签筛选扫描命中（扫描阶段提前跳过不匹配标签的规则，不占用 `HIT_LIMIT` 配额，并纳入缓存键与请求键）。
6. **外部变量支持（`define_global`）**
   - `analysis::Options` 增加 `yara_vars: BTreeMap<String, YaraVar>`（支持布尔／整数／字符串；CLI 支持 `--yara-var KEY=VALUE` 与 `str:`/`bool:`/`int:` 显式前缀，MCP 支持 `yara_vars` 对象）；
   - 编译入口（内联源码、文件／目录、规则库）统一调用 `compiler.define_global`，严格校验变量名合法性与长度上限；
   - 外部变量纳入 `YaraSpec::cache_identity`、结果缓存键、TUI 请求键与编译缓存键。
7. **进程内有界编译产物 LRU 缓存**
   - 按规则源内容指纹（规则库源清单摘要、无 `include` 的文件／目录摘要或内联源码摘要）、外部变量签名与 `yara-x` 版本构建确定性键，在进程内维护有界 LRU 缓存复用 `Arc<yara_x::Rules>`、`digest`、`rule_count` 与 `warnings`（含 `include` 的 `--yara-file` 跳过复用以避免依赖文件改动导致陈旧）；
   - TUI 反复切插件或 MCP 连续扫描多个镜像／不同 PID 时免去重复编译开销，同时不引入不可信磁盘字节码反序列化风险。
8. **物理内存 YARA 扫描多线程并行加速**
   - `yara::scan_physical_with_workers` 利用 `Image` 与 `Arc<yara_x::Rules>` 的线程安全性，在连续大区段上将 16 MiB + 4 KiB overlap 窗口批处理分发至有界 worker 线程池（最多 4 线程）并行扫描；
   - 主线程按原始窗口顺序合并命中、执行既有去重键（`SeenKey`）、强制执行 `HIT_LIMIT` 截断顺序并实时响应 `Job` 取消与进度回报；扫描输出与单线程实现逐字节一致。

### Phase 3（P1 / P2）：取证闭环与规则库精细治理（后续阶段）

9. **物理命中归属反查与内核虚拟内存扫描**
   - 将 `linux.yarascan` / `windows.yarascan` 命中的物理地址反查回所属进程 VMA/VAD 或内核模块；
   - 新增内核虚拟地址空间／驱动模块 YARA 扫描能力，支持跨非连续物理页检测 LKM 与内核驱动植入。
10. **Dossier / Triage / Malfind / Dump 联动**
    - 在 `dossier::run_triage` 与 `correlate_pid` 中提供可选规则库扫描开关，将 YARA 命中作为证据信号聚合至进程画像；
    - 支持仅对 `malfind` 检出的可疑区域运行规则库扫描，以及在 TUI/MCP 中对命中 VMA/VAD 一键转储。
11. **区域过滤、扫描限额配置与 Windows 虚拟/Minidump 容器支持**
    - 增加仅扫描可执行段／私有内存区域选项，并允许按需覆盖单进程预算、单块超时与上下文长度；
    - 补齐 `windows/container.rs` 路径（用户态 Minidump 与纯虚拟／内核转储容器）的 YARA 扫描支持。
12. **规则库精细治理与加载器统一**
    - 支持检视规则集内部规则名与标签清单、TUI 规则页 `/` 搜索筛选、单条高误报规则屏蔽（exclude list）、原地重命名／修改路径与一键全启／全停；
    - 将 `--yara-file` 单文件／目录加载路径对齐规则库的 `cap_std` 无符号链接与严格 `include` 安全校验。

---

## 实施进度与验收记录

| 阶段 | 包含项 | 状态 | 说明 |
| --- | --- | --- | --- |
| Phase 1 | #1 Linux 前置 PID 过滤与缓存键、#2 双平台 `--pids`、#3 Linux 稀疏页表跳过、#4 Inspector 命中地址优先 | 已完成 | 已实现并通过单测与回归验证 |
| Phase 2 | #5 `tags`/`meta` 与标签筛选、#6 外部变量 `--yara-var`、#7 进程内编译缓存、#8 物理扫描并行加速 | 已完成 | 已实现并通过引擎、CLI、MCP、TUI 与端到端测试验证 |
| Phase 3 | #9 物理反查与内核扫描、#10 Triage/Dossier/Dump 联动、#11 区域过滤与容器支持、#12 规则库精细治理 | 规划中 | 后续独立 PR 推进 |

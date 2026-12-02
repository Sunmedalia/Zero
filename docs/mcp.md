# MCP 与 Agent 调用

[← 项目首页](../README.md) · [使用指南](usage.md) · [调用示例](../.agents/skills/zero-forensics/references/calls.md)

构建 `cargo build --release --locked --bin zero`，运行 `zero mcp` 启动 stdio 服务。发布包只提供一个 `zero` 可执行文件；原 `zero-mcp` 启动方式改为 `zero mcp`。客户端配置使用 `"command": "/path/to/zero", "args": ["mcp"]`。通过项目的 `.codex/config.toml` 或 `.mcp.json` 配置 stdio 服务；移动项目后检查配置路径。相对路径以 `ZERO_ROOT` 为基准，未设置时使用启动目录。镜像始终留在本地，在线请求只用于符号。

## 工具与快照分页

工具包括 `zero_plugins`、`zero_symbols`、`zero_symbols_generate`、`zero_diagnose`、`zero_doctor`、`zero_analyze`、`zero_results`、`zero_dump`、`zero_dossier`、`zero_triage`、`zero_inspect`、`zero_yara_library_*` 和 `zero_cache_list`。其中 `zero_inspect` 支持 `view: "all"|"hex"|"struct"|"disasm"|"telescope"`、`telescope: true` 与 `telescope_depth`（1–16，默认 6），返回只读地址翻译、Hex/ASCII、ISF/PDB 结构体字段、Capstone 反汇编以及带内核符号／模块、进程 VMA／VAD 权限路径和字符串／反汇编预览的有界递归指针链。

1. 调用 `zero_analyze`，传入镜像、插件、精确符号以及可选 `limit`、`output`。默认返回 50 行，最多 200 行，并返回 `result_id`。
2. 用 `zero_results` 传入 `result_id`、`offset: next_offset` 和 `limit`，直到 `next_offset` 为 null。
3. `zero_results` 的可选 `output` 导出整个快照，不受当前页影响。JSON 保留完整状态和诊断，CSV 只包含表格。

```json
{"result_id":"使用首次分析返回的 ID","offset":50,"limit":50,"output":"exports/all.json"}
```

**接口迁移：** `zero_analyze` 不再接受 `offset`，包括 `offset: 0`；旧调用会返回迁移提示。首次分析直接省略 offset，后续分页改用 `zero_results`。更新客户端工具清单并重启服务。

快照固定本次执行的结果，即使源文件后来变化也不重新分析。新分析返回新 ID。默认最多 8 个快照，闲置 30 分钟过期，服务重启后全部 ID 失效；失效时重新分析。部分结果保留 `complete: false` 和全部诊断，快照不属于成功结果缓存。`no_cache: true` 跳过成功缓存，仍可生成分页快照。

`linux.pslist.full`（别名 `linux.pslist`）提供完整进程字段，支持 `pid`、
`include_threads`、`decorate_comm`。后两项为布尔值，其他插件不能启用这两项。
有完整版和精简版的 Linux 插件分别使用 `.full` 和 `.basic` 规范名称。例如，
`linux.pslist` 和 `linux.pslist.PsList` 继续选择 `linux.pslist.full`，短名
`pslist` 继续选择 `linux.pslist.basic`。
模块跨视图 `linux.modxview` 支持布尔参数 `plain_taints`（CLI `--plain-taints`），其他插件不能启用此项。
CLI 对应 `--threads`、`--decorate-comm`，详见 [对齐进度](volatility-parity.md)。

## 任务与错误

同时只执行一个分析、符号查询／下载或转储任务。繁忙时新的此类请求返回 JSON-RPC `-32000`，任务结束后重试；ping 和已有快照读取仍可用。发送 `notifications/cancelled`，其 `params.requestId` 指向正在执行的请求，可取消该任务；等待原请求结束后再提交新任务。

每条输入请求上限 1 MiB，超限时丢弃该行并保留连接。参数按 schema 校验。工具失败检查 `isError`，分析结果另检查 `complete` 和 `diagnostics`；零行不代表完整覆盖。

`offline: true` 禁止该调用的符号网络请求。离线且没有远程索引时，用 `zero_analyze` 的 `banners` 插件识别内核，`zero_symbols` 仍需要索引。`zero_results` 只读取本服务快照，不访问镜像或网络。

`zero_symbols_generate` 使用服务端选择的 dwarf2json。可在 MCP 服务的启动环境中将 `ZERO_MCP_DWARF2JSON` 设为受信任的转换器绝对路径。自动生成返回 `needs_candidate: true` 时，从 `candidates` 中选择所需版本和来源，用对应的 `candidate` 序号重试，并省略 `refresh`。

`zero_dump` 要求显式目录和清单路径；进程模式还要求 PID，`module` 模式可省略 PID，`kernel-module` 模式使用 start 指定 struct module 地址且不接受 PID，最多返回 200 条清单行；完整清单见 output，不使用分析快照分页。对于 Windows PE/DLL/模块转储（`mode: "pe" | "dll" | "module"`），支持可选 `pe_layout`（`"raw"` | `"realign"` | `"unmap"`，默认 `"raw"`），用于按虚拟节表重映射或按 `FileAlignment=0x200` 紧凑反映射重建 PE 并在 `kernel_identity.pe_reconstruction` 记录补零范围与 SHA256。

`zero_analyze` 支持 `windows.findevil`（别名 `windows.pe_sieve`，可选 `pid`/`pids`）深度恶意内存检测与 Moneta 降噪分级；`zero_dossier` 与 `zero_triage` 返回按进程与模块实体（`module_entities`）跨插件聚合的多维风险评分、`priority`、`anomaly`、`dimension`、`noise_reason` 及覆盖边界摘要（`summary`），所有线索均为待复核证据而非恶意定性。

```sh
cargo test --locked --test native mcp_
```

## Windows 符号下载兜底

在线下载精确 PDB 时，微软返回 HTTP 404 会自动转向 [Volatility 官方 Windows 符号包](https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip)。程序用 HTTPS Range 读取 ZIP 目录和精确条目，不下载整个包；按 PDB 名称、GUID 和 Age 找到候选后，再校验 ISF 内部身份和架构。未知或多个候选明确报错，禁止使用邻近构建。

取得的 ISF 和来源清单保存到 `.zero/rust/symbols/isf/windows/`，后续可以离线复用。`offline: true` 不访问微软或官方 ZIP。超时、503、损坏 PDB 与转换失败不会自动触发官方包下载；已有 PDB 缓存失效后重新下载若返回 404，则会使用同一兜底路径。官方包也无精确匹配时，错误会保留身份及原因，TUI 提示导入精确符号。

`zero_dump` 的 `mode: "kernel-module"` 对应 Linux ModuleExtract，输出重建 ELF；补零范围、文件 SHA256 与完整路径保留在结果元数据中。

`zero_analyze` 的 `linux.kallsyms` 支持 `core`、`modules`、`ftrace`、`bpf` 四个布尔参数；全部省略或 false 时选择全部来源，其他插件不能启用这些参数。

`zero_analyze` 的 `windows.pe_symbols` 入口需要 `source`
（`kernel` 或 `processes`）及 `module`（模块文件名），另提供 `symbol_names`
字符串数组或 `addresses` 字符串数组。地址字符串支持十进制和 `0x`，避免 JSON
数值丢失 64 位精度。列表最多 4096 项；两者同时提供时名称优先。

`zero_analyze` 的 YARA 扫描插件（`linux.yarascan`、`windows.yarascan`、`linux.vmayarascan`、`windows.vadyarascan`）支持 `pattern`、`yara_file`、`yara_rules`、`yara_library`／`yara_sets` 四选一输入。规则模式下还支持 `yara_vars`（对象，值为字符串／整数／布尔，传入 `define_global`）与 `yara_tags`（标签名数组，匹配任一标签即保留），并在返回结果的 `kernel_identity.yara_rule_metadata` 中附带命中规则的 `tags` 与 `meta`。`linux.vmayarascan` 与 `windows.vadyarascan` 同时接受 `pid` 与 `pids` 进程列表。本地规则库可通过 `zero_yara_library_list`、`zero_yara_library_add`、`zero_yara_library_remove`、`zero_yara_library_set_enabled` 与 `zero_yara_library_check` 管理。

`zero_analyze` 的 `linux.containers` 支持 `pid` / `pids` 筛选进程并返回容器命名空间、cgroup v1/v2、OverlayFS 与待复核逃逸线索（容器聚合摘要位于 `kernel_identity.containers.by_container`）。`windows.lsass` 默认返回脱敏摘要视图；传入 `reveal_secrets: true`（仅允许用于 `windows.lsass`）可显式输出完整解密凭据。

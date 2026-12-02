# 使用指南

[← 项目首页](../README.md) · [终端界面架构](tui.md) · [MCP](mcp.md) · [兼容矩阵](compatibility.md) · [开发与发布](development.md)

本页覆盖 TUI、CLI 和全部 Linux 插件的字段与边界。命令均从项目根目录运行。

- [1. 安装与启动](#1-安装与启动)
- [2. 界面总览](#2-界面总览)
- [3. 准备镜像与符号](#3-准备镜像与符号)
- [4. 分析、结果与导出](#4-分析结果与导出)
- [5. 快捷键与鼠标](#5-快捷键与鼠标)
- [6. 命令行](#6-命令行)
- [7. Linux 插件参考](#7-linux-插件参考)
- [8. Windows 要点](#8-windows-要点)
- [9. 设置、缓存与运行数据](#9-设置缓存与运行数据)
- [10. 验收基线](#10-验收基线)

---

## 1. 安装与启动

```sh
cargo build --release --locked
(cd ts && npm install --no-audit --no-fund && npm run build)
./target/release/zero --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip
# 或安装到 Cargo bin 目录；之后 zero 打开 TUI，zero analyze 执行分析，zero mcp 启动 MCP
cargo install --path . --locked
```

不带参数启动进入**资源库**：保留资产清单，但不恢复上次的镜像，Space 选用镜像，匹配完成后自动进入对应分析页；Enter 选用并进入分析。显式 `--image` 直接进入分析工作台，并自动识别系统、匹配本地符号。镜像始终只读；`--offline` 完全禁止网络请求。首次进入按 `i` 或点击“选择镜像”开始准备；准备完成不会自动运行分析。

## 2. 界面总览

![分析页](assets/analysis.svg)

### 页面与标签

第一行是三个页面：**资源库**、**分析**、**缓存**，用 `1`／`2`／`3` 切换，也可点击或用 Ctrl+←/→ 循环；其后是系统选择 Linux／Windows：默认按镜像 banner／PDB 签名自动识别，识别出的系统直接高亮并切换到对应插件，点击另一个系统改为手动指定，点击已高亮的系统不做任何事。`S` 打开 Linux／Windows 选择；选用新镜像时重新自动识别，不显示“自动”选项。

`/` 跟随焦点：插件区在插件框内搜索插件，内容区在结果区内搜索内容；Esc 撤销或关闭搜索。

分析页结果表的标题行是**打开的页面标签**，与浏览器标签相同：

- 点击或搜索打开插件、或得到结果时打开标签；进入分析时默认选中的插件不开标签。同一插件只占一个标签，同一条导出记录或同一个历史文件再次打开时复用原标签，标题前缀“记录·”。当前标签高亮，并显示完整／部分／历史状态。
- 还没显示过任何内容的标签（例如长任务运行中改点了别的插件，原任务被取消）会被下一个打开的插件直接复用，不会堆出一排空标签。
- 点击切换，点击 `×` 或鼠标中键关闭；Ctrl+PgUp／Ctrl+PgDn 切换，Ctrl+W 关闭当前标签。
- 标签保持可读宽度；放不下时用右侧 `<`／`>` 平移展示，不会切换当前分析结果。选中新标签时自动将其滚动到可见区域。
- 关闭标签会丢弃其内存结果，再次打开读取成功缓存或重新运行；关闭当前标签切到右侧相邻标签，没有则切到左侧。运行中的标签需先按 Esc 取消。更换镜像或从资源库选用其他符号文件时，插件标签随结果清除，导出记录标签保留。插件分析中的符号选择会重试发起请求，并保留已打开的标签。

分析页第二行直接显示镜像、符号及验证信息，不重复显示系统名称。资源库仍显示镜像、符号准备状态与在线／离线模式。点击镜像或符号名称打开它的详情（路径、大小、SHA256、识别出的内核等），不会重新导入。分析运行时，结果区中央显示“运行中 ●·· · 进度 · 用时 · Esc 取消”；已有结果时浮在结果上方。

### 布局

| 终端尺寸 | 布局 |
| --- | --- |
| 低于 60×16 | 只显示尺寸提示，可按 q／Ctrl+C 退出 |
| 80×24 起 | 插件与结果按焦点切换，保留 Linux／Windows 按钮，插件框底部 `<<` 收起列表，内容区左下角 `>>` 展开（兼容 `B`） |
| 100×24 起 | 24 列插件菜单与结果并排 |
| 160×28 起 | `d` 详情改为 38 列右侧栏（较小尺寸覆盖结果区） |

内容超出时，结果表、资源列表、插件菜单、详情和缓存列表的右边框显示滚动条：点击轨道跳转，按住滑块拖动。底部固定两行：状态行，以及当前区域的操作按钮；放不下的操作收进“更多 ?”。

### 主题

`,` 打开设置，在“界面主题”一行按 Enter 或 ←→ 切换，立即生效并保存。可选：

| id | 名称 | 适合 |
| --- | --- | --- |
| `auto` | 自动（默认） | 跟随终端：启动时向终端查询背景色（OSC 11），浅色背景用纸白、深色用石板；终端不回答时读 `COLORFGBG`，仍不知道则用石板。设置里显示检测结果，如“自动（终端浅色 → 纸白（浅色））” |
| `slate` | 石板 | 深色终端 |
| `light` | 纸白 | 浅色终端、投影、截图 |
| `solarized` | Solarized | 熟悉 Solarized 配色的用户 |
| `phosphor` | 荧光绿 | 复古终端风格 |
| `contrast` | 高对比 | 低视力或强光环境 |

<p align="center"><img src="assets/theme-light.svg" alt="纸白主题" width="720"></p>

## 3. 准备镜像与符号

```mermaid
flowchart TD
    A[资源库：选用镜像] --> B[自动识别系统，精确匹配本地符号]
    B --> C{精确候选}
    C -->|唯一| D[自动选用]
    C -->|多个| E[手动选择，包括 ZIP 内候选]
    C -->|没有| F[M 在线查询并下载匹配符号]
    E --> D
    F --> D
    D --> G[x 进入分析]
    G --> H[点击插件：显示已有结果或立即运行]
    H --> I[验证页表，显示完整或部分结果]
    I --> J[搜索、排序、分页、详情和导出]
    G --> K[D 转储表单，预填 PID]
    K --> L[明确执行，生成二进制与 SHA256 清单]
```

![资源库](assets/assets.svg)

### 支持的镜像与容器格式

Zero 自动按文件魔数与头部识别只读内存镜像格式（不依赖扩展名，文件浏览器默认显示以下常见后缀）：

| 格式 | 常见扩展名 | 说明 |
| --- | --- | --- |
| RAW / LiME | `.raw` `.bin` `.mem` `.img` `.lime` | 线性物理镜像与 LiME v1 分段镜像；空洞显式报错，不静默补零 |
| AVML | `.avml` | Snappy 压缩的 AVML v2（含混合 LiME v1 段），按块按需解压并校验 CRC-32C |
| ELF Core (QEMU/KVM) | `.elf` `.core` | `PT_LOAD` 物理段、`QEMU` vCPU 寄存器状态与 `VMCOREINFO` 注释 |
| VMware Snapshot | `.vmem` `.vmsn` `.vmss` `.vmsst` | 独立内嵌快照或 `.vmem` + 同名 `.vmsn/.vmss/.vmsst` 伴随元数据 |
| Linux `makedumpfile` / kdump | `.kdump` `.vmcore` `vmcore` | `KDUMP   ` v1–v6 压缩转储（无压缩 / zlib / LZO / Snappy / Zstd）；区分 1st/2nd bitmap 物理存在页、纯零页过滤与被排除页/空洞，按需解压并带 16 MiB 有界 LRU 页缓存，自动提取 `offset_vmcoreinfo` / `offset_note` 供 `--from-image` 符号生成联动 |
| AFF4 | `.aff4` | 标准 AFF4 / Rekall ZIP/ZIP64 容器，解析 `information.turtle` RDF、`aff4:Map`（含稀疏零区/符号流与不可读空洞）与 `aff4:ImageStream` bevy 分段（Stored / Zlib / Deflate / Snappy / Zstd），按需随机读取，不整包解压落盘 |
| Windows Crash / Minidump / 休眠 | `.dmp` `.dump` | 完整/内核/位图/小型转储、用户态 `MDMP` 与受支持的休眠镜像 |
| 外层压缩封装 | `.gz` `.zst` `.xz` | 支持上述任意镜像格式的外层流式解压缓存 |

### 资源库

资源库管理镜像、本地符号（JSON／JSON.XZ／ZIP）和远程符号索引。上方“镜像／本地库／远程索引”标签各占一页（Tab／Shift+Tab 循环），筛选条件与选中位置分别保留。

点击镜像先预览，尚未识别时后台读取内核信息。终端至少 100 列、28 行时在右侧显示详情，包括完整 Linux banner 或 Windows PDB 标识；再次点击同一镜像才选用。Space / Enter 仍可直接选用。

- 高亮行表示正在浏览，“●已选用”表示当前分析对象。`i`／`y` 导入镜像／符号，`a` 导入当前类型；Space 选用并在匹配成功后自动进入分析，Enter 选用并进入分析，`d` 查看详情，Delete 移出清单。导入只登记路径，移出只修改项目清单，原文件始终保留。
- 选用镜像后先**校验镜像**（完整读取一遍计算 SHA256，状态行显示“校验镜像 SHA256: 已读 / 总量 MiB · 百分比”），再自动识别系统并精确匹配本地符号：唯一候选自动选用；多个候选（包括 ZIP 内各成员）由用户选择。系统不明确时按 `S` 手动选择。
- 校验每个会话只做一次，`d` 详情显示完整 SHA256（“本次会话已校验”；尚未校验时显示上次的记录）。这个摘要是结果缓存的键，也决定能否复用上次的 Windows 内核定位，因此在选用镜像时完成，分析插件不再等它。`V`（命令面板“校验镜像 SHA256”）对当前镜像单独执行；镜像文件变化后再次选用会重新校验。Esc 可取消，取消后不进入匹配。
- `m` 重试本地匹配，`M` 查询、下载并选用远程精确符号，多候选先选择。两者始终作用于**当前选用**的镜像，列表里高亮另一个镜像不会改变匹配对象。
- 匹配结果绑定镜像与符号文件元数据，未变化时复用，切换镜像后清除。
- 首次选用镜像时识别出的内核 banner（Linux）或 PDB 身份（Windows）与该镜像文件绑定，镜像条目下显示“已识别 Linux 3.2.0-4-amd64”之类的一行，`d` 详情列出全部候选。文件大小、修改时间或 inode 变化后绑定失效，需要重新识别。
- 搜索框只在编辑或已有查询时出现；`/` 搜索当前列表。

匹配规则：Linux 按完整 banner 匹配 [Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols) 的索引；Windows 按 Microsoft PDB 名称、GUID 和 Age 精确匹配。没有候选会明确说明，**从不按相近版本猜测**。

### 远程索引

- 列表上方有两个视图：**全部索引**（整个仓库索引，可搜索）和**镜像匹配**（当前镜像 banner／PDB 的精确匹配）。两者分开保存，用镜像精确匹配之后全部索引仍在；点击视图标签或按 `z` 切换。没有选用镜像时“镜像匹配”提示先选用镜像。
- 远程仓库默认是 Abyss-W4tcher/volatility3-symbols，可在 `,` 设置的“远程符号仓库”一行改成任意结构相同的 GitHub 仓库；修改后旧仓库的列表清空，打开“远程索引”读取新仓库的索引。
- 索引获取一次后保存在 `.zero/rust/symbols/banners_plain.json`（自定义仓库为 `banners_plain-<仓库摘要>.json`）。之后每次打开“远程索引”都直接读取这份本地索引，不访问网络；`g` 同样复用它，只有本地没有时才下载；`r` 重新下载。
- `g` 获取完整索引，`/` 在引擎中检索整个索引：每次返回前 500 项并显示匹配总数；内核版本以搜索词开头的优先，其次整词匹配，再按版本从新到旧。
- 索引条目可以是仓库路径，也可以是该仓库 Releases 资产的完整 URL（当前上游格式），都规范化为仓库相对路径；其他来源的 URL 一律拒绝。只列出原生引擎能转换的 Linux x86_64／ARM64 条目。
- 解析后的索引按文件版本保留在内存中；状态行显示条目数与更新时间。
- 点击条目打开详情：发行版、内核版本、架构、编译器与构建信息，完整 banner、文件名和下载链接。底边的按钮可直接点击：“下载并选用 Space”（已选用镜像时出现，下载后按镜像校验 banner 并选用）、“仅下载 w”（只保存到本地库）、“本地库查看 L”（已下载时出现）。
- `t` 切换本地／远程，`r` 刷新。离线时读取缓存索引，没有完整匹配时显示 0 个候选。

### 生成符号

仓库没有对应构建时，`K` 打开“生成当前镜像符号表”：

- Ubuntu / Debian / Kali（amd64、arm64）可自动查找官方调试包；先展示候选构建、下载来源和索引提供的大小，选择后下载生成。只提取 ELF／config，不安装 deb、不执行维护脚本。
- 官方源缺少对应构建或无法确定架构时，填写匹配的调试 ELF、内核配置与 dwarf2json 路径。
- 生成后校验完整 banner，保存到本地符号库并选用，不自动运行分析。详见 [6.3](#63-符号识别下载与生成)。

### 文件选择器

分析页 `i`／`y` 或资源库 `a` 会打开配置目录的文件弹窗（点击第二行的镜像／符号名称显示其详情；尚未选用时才打开文件弹窗），列出该目录的实际文件与子目录：

| 按键 | 作用 |
| --- | --- |
| ↑↓ | 选择 |
| Enter／→ | 打开目录；文件条目用已选对象进入分析 |
| ←／Backspace | 上级目录 |
| Space／Shift+Space | 选用文件或当前目录／选用当前符号目录 |
| Tab | 在镜像与符号目录间切换 |
| `w` | 返回当前类型的配置目录 |
| `p` | 手动输入路径 |
| `d` | 文件详情 |

## 4. 分析、结果与导出

### 运行插件

- 左侧菜单每行一个插件，标题显示当前类别。点击插件或 Enter：已有结果立即显示，没有当前参数的结果则自动运行。
- `R` 或 Ctrl+R 明确运行当前插件与参数草稿，`r` 跳过结果缓存强制重跑。
- `P` 编辑适用参数：PID 只对支持的插件出现，hive／key 用于 printkey，搜索模式用于模式搜索插件；Windows 下 Ctrl+T 展开架构与分页附件高级配置。
- 每个插件与参数组合各自保存结果，以及筛选、排序、选中行和横向位置。

### 任务

- 同一时刻只有一个后台任务。浏览资产、已有结果或切换页面不打断任务。
- 点击尚无结果的插件或选用新对象，会取消当前任务，等线程退出后只执行最后一次请求。结果绑定实际执行的参数快照，旧任务的事件不会更新新对象。
- 进度已知时显示百分比，未知时显示阶段、已用时间与取消入口；`l` 查看最近 200 条任务消息。
- 失败可修复参数、路径或在线模式后重试。部分结果和诊断可以查看、导出；它们连同全部诊断保存在单独的部分结果缓存（`<键>.partial.json`），下次直接读取并仍标为“部分”，但不会进入成功缓存。

### 浏览结果

- 结果标题显示插件与完整／部分／历史状态，底边显示筛选数量、可见行范围和结果来源：“重新分析 · 用时”表示引擎刚刚分析，“读取缓存 · 用时”表示读取了磁盘上的成功缓存；用时后的“（含镜像校验）”只在镜像没有预先校验时出现（例如选用后文件被改写），表示这次请求还读取了整个镜像。切回本次会话已经显示过的结果时不访问引擎，状态行写“本次会话已加载，未重新运行”；`r` 忽略缓存重新分析。底部状态栏在“内容 │”之后始终带一个来源标记：绿色“缓存读取”或蓝色“重新分析”，其他提示替换状态文字时它也保留。
- 镜像内容摘要（3.6 GB 约 20 秒）在选用镜像时完成，见[资源库](#资源库)。新会话的第一个插件仍要定位内核和加载符号，之后同一会话的插件只做插件本身（多为毫秒级）。部分结果同样保存在本地（部分结果缓存），下次打开直接读取。在设置中打开“镜像摘要：文件未变时复用上次摘要”（见 9.1）后，新会话选用镜像时也不必完整读取。
- `/` 实时筛选（Esc 撤销），支持空格多词组合、`!keyword` 反选、`列名:值` 按列子串筛选、`列名:=值`（及 `列名:=""`）按列精确筛选与双引号值；`s` 选择排序列（再选同列反转），数字与十六进制按数值排序。
- 非树视图按 `←`／`→` 或点击表头／单元格切换选中列；按 `F` 打开当前列的**频次聚合表**（降序频次、占比与条形分布），支持 `←`／`→` 切列、`Enter` 一键下钻、`!` 排除该值、`c` 复制与 `t` 展开标签页。
- `x` 打开只读**内存检查器**：支持 `1` Hex、`2` 结构体（含底部 Hex 字节联动高亮，Hex 页 `n`／`p` 切字段）、`3` Capstone 反汇编与 `4` Telescope 智能指针链（有界递归、环检测、缺页边界、模块／符号／VMA／VAD 标注与字符串／反汇编预览）；`Enter` 跟随指针，`←`／`Backspace` 后退、`→` 前进并展示导航面包屑。
- `[`／`]` 或 PgUp／PgDn 翻页；`n` 设置每页行数（1–10000，`auto`／`0` 自动填满）。终端变小时实际行数不超过可见高度，翻页不会跳过看不到的行。
- 短列按内容收紧，长字段限宽；Alt+←/→ 横向滚动，`d` 查看完整字段。
- `pstree` 显示可展开的进程树，←／→ 折叠／展开。
- 无搜索匹配、正常空结果和不完整分析分别有说明；`v` 查看全部诊断。

### 为什么是“部分”

表中每一行都来自已读取并通过校验的对象；诊断列出无法读取或前后矛盾、因此没有列出的部分。Volatility 遇到这些对象通常静默跳过，所以同一镜像在 Volatility 中看起来“完整”，行数却相同或更少。状态行与 `v` 弹窗按类别汇总诊断：

| 类别 | 含义 | 能否改善 |
| --- | --- | --- |
| 页面不在镜像中 | 对象所在页已换出到 pagefile／swapfile、未提交，或不在镜像范围内 | 附加采集时的 pagefile／swapfile |
| 对象前后矛盾 | 链表指针、父指针或对象头与相邻对象矛盾；运行中采集的镜像常见，进程、线程或对象在采集过程中被创建或释放 | 不能，镜像本身如此 |
| 布局未验收 | 结构布局来自声明来源，尚未与此精确 PDB／驱动身份的真实样本对照 | 结果可用，需要核查 |
| 达到上限 | 读到的计数超过安全上限，按无效数据处理 | — |

例如 3.6 GB 的 Win11 样本在本机分析时，`windows.pslist` 列出 102 个进程，有 4 条诊断。它们指向同一个正在退出的进程：该进程的 `ActiveProcessLinks` 已被覆盖为文本 `-headers`。从链表另一端反向遍历后，其余进程全部列出。正常状态不算诊断：例如 Registry、MemCompression 这类最小进程的 `EPROCESS.Peb` 本来就是 0，`cmdline`／`envars`／`dlllist`／`iat` 对它们不输出行，也不因此标记为部分结果。

### 导出与历史

- `e` 导出全部筛选结果（不受当前页影响，包括折叠树内的匹配行）为 CSV 或 JSON。导出路径可在弹窗中修改，同名文件原子替换。
- `h` 浏览导出目录中的历史 CSV／JSON，使用相同的筛选、排序、详情和分页。
- 每次成功导出都会在缓存中留下**导出记录**（含导出文件的本地副本），可在缓存页重新打开，见 [9.3](#93-导出记录)。

### Dump

`D` 打开转储表单：Linux 提供 Process／Range／ELF／模块 ELF，Windows 提供 Process／Range／PE 等模式，用 Alt+数字 切换模式，Tab／Shift+Tab 切换字段。结果行含 PID 时自动预填，仍需点击“开始转储”或 Ctrl+Enter 明确执行；Esc 取消。默认目录为导出目录下的 `dumps/`。详见 [7.4](#74-dump)。

## 5. 快捷键与鼠标

所有按键、标签、命令面板、工具栏与底部按钮来自同一张动作表（`src/tui/actions.rs`），因此不会出现“面板里有、工具栏里没有”的情况。`?`／Ctrl+P 打开命令面板，可按空格分隔多个词搜索，支持 `cache`、`dump`、`pid` 等英文词。

### 全局

| 按键 | 操作 |
| --- | --- |
| `1` `2` `3`／Ctrl+←→ | 资源库／分析／缓存 |
| Ctrl+PgUp／Ctrl+PgDn／Ctrl+W | 切换／关闭顶部页面标签 |
| `?`／Ctrl+P | 命令面板 |
| `H` | 帮助与完整快捷键 |
| `,` | 设置：目录、分页、在线模式、界面主题、远程符号仓库、镜像摘要复用 |
| `S` | 选择分析系统（Linux／Windows） |
| `o` | 在线／离线 |
| `i`／`y` | 选择镜像／本地符号 |
| `m`／`M` | 当前镜像本地匹配／远程精确匹配 |
| `b` | 无需 ISF 识别内核 banner |
| `V` | 校验当前镜像 SHA256（本次会话已校验时直接显示） |
| `c`／`3` | 缓存页 |
| `l`／`h`／`v` | 任务日志／历史导出／诊断 |
| Esc | 关闭弹窗；分析页先清除筛选，再取消任务 |
| `q`／Ctrl+C | 弹窗确认退出（Enter 确认、Esc 取消）／立即退出 |

### 资源库

| 按键 | 操作 |
| --- | --- |
| Tab／Shift+Tab | 镜像／本地库／远程索引 |
| Space／Enter | 选用／选用并进入分析 |
| `a`／Delete | 导入当前资产／移出清单（原文件保留） |
| `d`／`/`／`r` | 详情／搜索／刷新 |
| `t`／`g`／`w`／`z` | 本地↔远程／获取索引／仅下载／全部↔匹配（远程：全部索引↔镜像匹配） |
| `K` | 生成当前镜像符号表 |
| `x` | 进入分析 |

### 分析

| 按键 | 操作 |
| --- | --- |
| Tab／Shift+Tab | 切换区域（镜像信息、插件、结果、详情） |
| ↑↓／`j` `k`、PgUp／PgDn、Home／End | 导航 |
| Enter | 插件区运行当前插件，结果区展开树或打开详情 |
| `p`／`R`／Ctrl+R／`r` | 搜索插件／运行／运行草稿／强制重跑 |
| `P`（Windows 表单内 Ctrl+T） | 参数（高级配置） |
| `/`／`F`／`s`／`n`／`[` `]` | 复合筛选（多词／`!反选`／`列:值`）／当前列频次聚合／排序／每页行数／翻页 |
| `d`／`x` | 字段详情／只读内存检查器（`1..4` 切 Hex／结构体／反汇编／Telescope，`←/→` 历史面包屑） |
| ←／→ | 进程树折叠／展开；非树结果表切换选中列 |
| Alt+←／Alt+→ | 横向滚动 |
| `e`／`D` | 导出／Dump |

### 缓存页

| 按键 | 操作 |
| --- | --- |
| ←→／Tab | 在范围列表与文件列表间切换 |
| Space／`x` | 勾选范围／清理已勾选（再按一次确认） |
| Delete | 删除当前条目；在镜像分组行上删除该镜像的全部分析结果（再按一次确认） |
| Enter／`r` | 重新打开导出记录、折叠／展开镜像分组／刷新 |

### 输入框

Ctrl+U 清空、Ctrl+A 全选、←→／Home／End 移动光标、Delete 删除；支持 Unicode 与终端粘贴。输入框默认选中原路径，直接输入即可替换。

### 鼠标

终端需支持 SGR 鼠标上报（xterm、iTerm2、Windows Terminal、tmux 均可）；不支持时一切仍可用键盘完成。

- **点击**：页面与页面标签、系统选择、资源列表条目、第二行的镜像／符号名称（打开详情）、插件、结果行、表头（排序，再点反转）、进程名称（展开／折叠）、工具栏按钮、对话框的每一行与按钮。点击弹窗外部关闭弹窗，不会穿透到页面。
- **中键**：关闭页面标签。
- **滚轮**：结果区每格移动 1 行，不按页边界跳动；列表、菜单、详情和缓存列表同样可滚动。
- **滚动条**：点击轨道跳转，按住滑块拖动；拖动时指针离开轨道也不中断。
- **列宽**：结果表头每列右侧的 `│` 分隔线可按住左右拖动调整该列宽度（3–240 格）；拖动不触发排序。调整按列名保存在当前结果视图中，切换标签或插件后恢复，更换镜像或符号后还原为自动宽度。
- **右键**：取消弹窗或当前任务。

## 6. 命令行

### 6.1 分析与导出

```sh
zero analyze --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --plugin pslist --output processes.json
zero analyze --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --plugin lsmod --output modules.csv
# 内存中的 Bash 历史
zero analyze --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --plugin bash --output history.json
# 内存中的 Zsh 历史（含开始／结束时间）
zero analyze --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --plugin zsh --output zsh-history.csv
zero --offline analyze --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --plugin iomem --output exports/iomem.json
```

- 多个符号匹配时 CLI 列出候选标签，用 `--symbol-choice '完整候选标签'` 选择。
- `--no-cache` 强制重新分析。
- 只有完整结果返回成功；部分结果仍会导出，但返回非零状态并输出诊断，且不写入成功缓存。
- JSON 保留完整性、诊断、banner、符号来源与页表地址；CSV 只保存表格字段，诊断在终端显示。
- `enable_cache` 开启时，`--output` 的每次导出都会写一条导出记录；保存失败只提示“导出记录未保存”，不影响导出本身。

### 6.2 Dump

```sh
# 只转储 PID 1；二进制目录与清单分别指定
zero dump --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --mode process --pid 1 --dump-dir exports/dumps --output dump-index.csv
# 指定用户虚拟地址范围（先用 maps 获取范围）
zero dump --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --mode range --pid 1 --start 0x608000 --end 0x609000 \
  --dump-dir exports/dumps --output range.json
# 导出含 ELF 头的映射
zero dump --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --mode elf --pid 1 --dump-dir exports/dumps --output elf-index.csv
# Windows：逐 VAD 导出进程内存
zero dump --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --mode vad --pid 7688 --dump-dir exports/vad
# Windows：重建导出进程 DLL 与内核模块（moddump 不需要 --pid）
zero dump --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --mode dll --pid 7688 --dump-dir exports/dll
zero dump --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --mode module --dump-dir exports/modules
# Windows：按节表重映射/反映射重建 PE，方便 IDA / Ghidra 直接逆向分析
zero dump --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --mode pe --pid 7688 --pe-layout realign --dump-dir exports/pe-realign --output pe-realign.json
zero dump --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --mode dll --pid 7688 --pe-layout unmap --dump-dir exports/dll-unmap --output dll-unmap.json
# Windows：提取进程打开与映射文件的驻留缓存内容
zero dump --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --mode files --pid 7688 --dump-dir exports/files
```

推荐使用 `dump --mode`；Linux 为 `process|range|elf|kernel-module`，Windows 为 `process|range|pe|vad|dll|module|files`。Windows PE/DLL/模块转储（`--mode pe|dll|module` 或 `analyze --plugin windows.pedump|windows.dlldump|windows.moddump`）另支持 `--pe-layout <raw|realign|unmap>`（TUI 转储弹窗中按 `F5` 循环切换）：

- `raw`（默认）：兼容既有转储布局，按原始 `PointerToRawData` 写回；
- `realign`：1:1 虚拟布局重映射，按虚拟节表修正 `PointerToRawData = VirtualAddress`、`SizeOfRawData`（扩展至 `VirtualSize` 对齐页边界）、`FileAlignment = SectionAlignment`、`SizeOfHeaders`、`ImageBase` 并将 `CheckSum` 归零，直接满足 IDA/Ghidra 静态加载；
- `unmap`：按 `FileAlignment = 0x200` 紧凑重排各节并按虚拟节大小保留脱壳/内存中展开的代码与数据，同步修正 PE 节表与可选头字段。

`realign`/`unmap` 遇到未驻留或换出页时按 4 KiB 页粒度补零，并将精确补零虚拟/文件偏移范围、节表映射、模式与产物 SHA256 记录在结果元数据 `kernel_identity.pe_reconstruction` 中，同时标记 `complete=false` 保留缺页诊断（不进入成功缓存）。原 `analyze --plugin procdump|memdump|elfdump` 调用保持兼容。

`linux.pagecache.inode_pages` 和 `linux.pagecache.recover_fs` 的 `--dump-dir` 需要支持硬链接。恢复目录和导出根目录应位于同一个文件系统，以便原子发布文件并保留已有证据。

### 6.3 符号识别、下载与生成

`zero diagnose --image images/memory.raw --symbols symbols/ --output diagnosis.json` 使用本地符号验证内核。省略 `--output` 时将文本报告写入标准输出。诊断未完成或没有符号候选通过校验时，命令会生成报告，并返回非零退出码。

```sh
# 返回内核 banner、仓库路径和下载链接
zero symbols --image images/linux-sample-1.bin.gz --output symbols-match.json
# 下载精确匹配到私有缓存；--refresh 强制刷新索引
zero symbols --image images/linux-sample-1.bin.gz --download --refresh
# 不指定 --symbols 时使用设置路径，并自动匹配下载缓存／仓库
zero analyze --image images/linux-sample-1.bin.gz --plugin threads --output threads.json
# 已下载匹配的 ISF 后可完全离线分析
zero --offline analyze --image images/linux-sample-1.bin.gz --plugin pscred --output credentials.json

# 离线从 x86_64 镜像的 BTF + kallsyms 生成；再次运行会校验并复用产物
zero --offline symbols-generate --image images/memory.raw --from-image

# 自动查找官方调试包并生成；保存到设置中的本地符号目录（默认 symbols/）
zero symbols-generate --image images/memory.raw --auto
# 多个候选时，根据输出的序号选择
zero symbols-generate --image images/memory.raw --auto --candidate 1
# 忽略 24 小时内的索引缓存，强制刷新官方源
zero symbols-generate --image images/memory.raw --auto --refresh
# 保留固定 Kali 6.8.11 ARM64 的兼容入口
zero symbols-generate --image images/kali.raw --kali
# 其他内核显式提供调试 ELF、内核 config 与 dwarf2json（默认后端）
zero symbols-generate --image sample.raw --elf vmlinux --config kernel.config --tool /path/to/dwarf2json --offline
# 通过内核 GNU Build ID 与显式 HTTPS debuginfod 服务器拉取精确调试符号（或设置 DEBUGINFOD_URLS）
zero symbols-generate --image sample.raw --debuginfod --debuginfod-url https://debuginfod.debian.net
# 试验性纯 Rust 原生 DWARF -> ISF 后端（与默认 dwarf2json 并存，不需外部 git/go/dwarf2json）
zero --offline symbols-generate --image sample.raw --elf vmlinux --converter native-dwarf
```

- 索引缓存 `.zero/rust/symbols/banners_plain.json`：在线模式每 24 小时更新，断网时使用有效的旧索引。
- ISF 存放在 `.zero/rust/symbols/isf/`，旁边的 `.source.json` 记录完整 banner、仓库路径与下载 URL。
- 下载校验 HTTPS、索引路径、ISF 格式与完整 banner，分析前继续验证页表。下载与解压上限各 256 MiB，连接超时 10 秒，总超时 90 秒，Esc 可中断；取消或失败不提交半个文件。
- 远程下载缓存命名为“可读名称 + 仓库路径 SHA256 后缀”；保存到本地库的文件使用 ISF 内容 SHA256 后缀。
- `--kali` 保留固定 Kali 6.8.11 ARM64 的兼容入口，与自动生成使用同一服务；先复用设置中的本地符号库或缓存中的精确 ISF。没有时，首次准备需要系统 `git` 与 Go（下载前检查，缺失时立即报错，也可用 `zero doctor` 提前查看；下载和解包由 zero 原生完成）；dwarf2json 固定在 `9f14607e0d339d463ea725fbd5c08aa7b7d40f75`，在独立构建目录编译，不作为运行时插件。生成的 ISF 记录 ELF／config／工具摘要、准确 syscall 表长度与页表配置，banner 不一致即拒绝。`--offline` 不获取任何缺失文件。
- `--from-image` 与 TUI“从镜像生成”共用生成服务。独立生成缺少 BTF、必需全局符号或不支持架构时，会明确记录原因，并尝试复用本地库／缓存中的精确非镜像来源 ISF；须通过完整 banner 与页表验证，保留文件与来源记录，多候选要求显式选择。取消、页表验证失败等错误不会触发此复用。TUI 会显示“已验证并复用本地精确符号表”，不把已有调试类型标为镜像生成。生成缓存按镜像摘要、生成器版本及引擎版本校验；命中后仍验证完整 banner 和页表重定位，跳过 kallsyms 解码与 BTF 转换。索引或产物损坏时自动重建，取消不会触发重建。同一镜像并发生成会提示任务正在执行。镜像自打开后发生变化时需重新打开，禁止沿用旧摘要与物理页缓存。
- 生成日志显示扫描、解码、BTF 解析／转换、页表验证、压缩保存和缓存校验阶段。缓存索引位于 `.zero/rust/symbols/build/image/`，随“符号／构建缓存”清理；本地符号库成品不受影响。
- CLI 和 TUI 的生成结果均持久保存到设置中的本地符号目录（默认 `symbols/<ISF摘要>.json.xz`），旁边保存 `.source.json`。来源记录包括完整 banner、ELF／config／工具摘要，自动下载生成时还包括官方包 URL、版本和包摘要。成功后输出实际路径；同内容复用，同名不同内容拒绝覆盖。
- `--auto` 优先复用本地已生成且精确匹配的 ISF；缺少时查询官方软件包目录。Ubuntu 查询 ddebs 和匹配的 archive／ports，Debian 查询主仓库、安全仓库及 archive，Kali 查询当前仓库和 old.kali.org。仅覆盖这些源仍保留的构建，不保证所有历史版本均可获取。
- 官方目录索引默认缓存 24 小时；缓存未找到目标时，在线刷新一次。请求失败会尝试使用有效旧缓存；同次查找对相同 URL 只请求、解析一次。CLI 使用 `--auto --refresh` 强制刷新，TUI 候选弹窗按 `F5` 刷新；离线时不允许强制刷新。
- 同一发行版／内核 release／架构／包版本的多个 banner 和官方来源合并为一个候选。生成结果的完整 banner 必须同时匹配当前镜像与选中候选；不同构建不合并。
- 下载、提取和转换阶段会记录摘要与完成状态。失败后重试会验证已有文件，跳过已完成阶段；损坏的提取文件重新提取，损坏的软件包仅使对应下载失效。同一构建或工具正在准备时提示稍后重试，不互相覆盖。
- 本地同内容成品复用时保留原来的来源记录。来源附件缺失或损坏会提示，但不阻止有效精确 ISF 的离线复用与分析；清理缓存不会删除本地符号成品。
- deb／ddeb 支持 XZ、gzip、Zstandard 数据成员。调试包下载上限 8 GiB，仅提取所需普通文件；不执行包脚本。首次生成需要 `git`、Go，或 CLI 使用 `--tool` 指定已有转换工具。
- `--offline` 不发起网络请求，可复用本地成品，或使用已缓存的官方索引、软件包和工具生成。清理符号／构建缓存只清理 `.zero/rust` 内的副本，不删除本地符号库成品。
- 生成必须使用对应构建的完整调试内核，普通内核、headers、System.map 或同版本源码不能替代 DWARF 类型信息。生成后仍需通过完整 banner 校验；能生成符号不代表所有新内核插件都兼容。
- `--debuginfod` 按内核 GNU Build ID（从 VMCOREINFO `BUILD-ID=`、ELF `PT_NOTE` 及内核只读段提取并交叉校验，或由 `--build-id` 显式指定）通过 `GET /buildid/<hex>/debuginfo` 拉取多发行版精确调试符号并缓存于 `.zero/rust/symbols/build/debuginfod/<build_id>/`。仅在显式提供 `--debuginfod-url` 或配置 `DEBUGINFOD_URLS` 环境变量白名单时发起请求，严格执行 rustls HTTPS-only（拒绝回环/链路本地 IP 与 `%`/`\` 路径转义）、大小上限、任务取消与 `--offline` 门控，并在入库前核验下载 ELF 的 `.note.gnu.build-id` 与镜像完整 `linux_banner`；通过 MCP 调用 `zero_symbols_generate` 时，`debuginfod_urls` 仅允许官方 HTTPS debuginfod 白名单（自定义镜像请通过宿主 `DEBUGINFOD_URLS` 或 CLI `--debuginfod-url` 配置）。
- `--converter native-dwarf` 为显式可选的试验性纯 Rust（`object` + `gimli`）DWARF → ISF 转换后端，与默认 `dwarf2json` 路径并存；默认仍使用 `dwarf2json` 与 `git`/`go` 工作流，在多发行版实机验收完成前不移除原有外部工具回退能力。

### 6.4 内存检查器（`inspect`）

只读检查内核虚拟地址、进程虚拟地址（`--space pid --pid <PID>`）或物理地址（`--space physical`），支持 Hex/ASCII、ISF/PDB 结构体、Capstone 反汇编与 pwndbg 风格 Telescope 指针链展开：

```sh
# 物理内存 Telescope 指针链展开（默认最大深度 6，自动环检测与缺页保护）
zero --offline inspect --image images/memory.raw --space physical \
  --address 0x1000 --length 128 --view telescope
# 内核符号结构体 + 指针链 JSON 输出
zero --offline inspect --image images/linux.raw --symbols symbols/linux.zip \
  --symbol init_task --struct task_struct --telescope --telescope-depth 6 --json
# 指定进程虚拟地址空间（自动标注 Linux VMA / Windows VAD rwx 权限与映射路径）
zero --offline inspect --image images/memory.raw --symbols symbols/ \
  --space pid --pid 1234 --address 0x7f0000001000 --view telescope
```

`--view` 可选 `all`、`hex`、`struct`、`disasm`、`telescope`；`--telescope` 可在 `--view all` 下同时启用指针链，`--telescope-depth` 限制递归深度（1–16，默认 6）。

### 6.5 缓存

```sh
zero cache list
zero cache clear --scope results,identification --dry-run
zero cache clear --scope results,identification --yes
# 范围：results、exports、identification、images、symbols、dumps 或 all
```

## 7. Linux 插件参考

共 63 个插件（含 `linux.pslist.full` 完整字段入口，详见 [Volatility 对齐进度](volatility-parity.md)）：`pslist`、`pstree`、`lsmod`、`psaux`、`envars`、`maps`、`lsof`、`sockstat`、`netscan`、`banners`、`pwd`、`pscred`、`threads`、`mountinfo`、`check_creds`、`dmesg`、`systeminfo`、`elfs`、`bash`、`zsh`、`malfind`、`psxview`、`check_modules`、`check_syscall`、`psstate`、`capabilities`、`fdsummary`、`procdump`、`memdump`、`elfdump`、`iomem`、`ioports`、`ptrace`、`keyboard_notifiers`、`check_exec`、`check_idt`、`tty_check`、`hidden_modules`、`library_list`、`pidhashtable`、`vmcoreinfo`、`ip_addr`、`ip_link`、`check_afinfo`、`kthreads`、`netfilter`、`tracepoints`、`ftrace`、`ebpf`、`boottime`、`pagecache`、`perf_events`、`vmayarascan`、`linux.process_spoofing`、`linux.modxview`、`linux.module_extract`、`linux.kallsyms`、`linux.psscan`、`linux.sockscan`、`linux.vmaregexscan`、`linux.pscallstack`、`linux.fbdev`。

TUI 插件菜单只列分析插件，转储统一在 `D` 中。这些都是本地 ISF 驱动的 Rust 实现，不执行 Volatility Python 插件。

### 7.1 字段

进程（`pslist`／`pstree`）字段为 PID、TGID、PPID、Name、Address，PID 0 不进入结果；`pstree` 用 PPID 表达父子关系。模块（`lsmod`）字段为 Name、Base（`module_core`／`core_layout.base`）、Size（整个核心内存区域，字节）。地址均为完整虚拟地址。

| 插件 | 字段 |
| --- | --- |
| psaux | PID、PPID、Name、CommandLine、Status |
| envars | PID、Name、Key、Value |
| maps | PID、Name、Start、End、Permissions、FileOffset、Path |
| lsof | PID、Name、FD、Type、Inode、Path、FileAddress |
| netscan | PID、Name、Protocol、LocalEndpoint、RemoteEndpoint、State、SocketAddress |
| sockstat | PID、Name、FD、Family、Type、Protocol、LocalEndpoint、RemoteEndpoint、State、SocketAddress |
| banners | Offset（物理地址）、Banner；无需 ISF |
| pwd | PID、Name、Root（全局路径）、CWD（相对进程根） |
| pscred | PID、Name、UID、GID、EUID、EGID、SUID、SGID、FSUID、FSGID、CredAddress |
| linux.process_spoofing | PID、PPID、Exe_Path、Cmdline_Basename、Comm、Cmdline_Spoofed、Comm_Spoofed、Exe_Deleted |
| linux.fbdev | Address、Device、ID、Size、Virtual resolution、BPP、State、Filename |
| linux.pscallstack | TID、Comm、Position、Address、Value、Name、Type、Module |
| linux.vmaregexscan | PID、Process、Offset、Text、Hex |
| linux.sockscan | Sock Offset（物理地址）、Family、Type、Proto、Source Addr、Source Port、Destination Addr、Destination Port、State、Filter |
| linux.psscan | OFFSET (P)（物理地址）、PID（TGID）、TID、PPID、COMM、EXIT_STATE |
| linux.kallsyms | Addr、Type、Size、Exported、SubSystem、ModuleName、SymbolName、Description |
| linux.module_extract | Base（struct module 地址）、File Size、File output；SHA256 和补零范围在元数据中 |
| linux.modxview | Name、Address、In procfs、In sysfs、In scan、Taints |
| linux.pstree.full | OFFSET (V)、PID、TID、PPID、COMM；支持 PID 列表、`--threads`、`--decorate-comm` |
| linux.maps.full | PID、Process、Start、End、Flags、PgOff、Major、Minor、Inode、File Path、File output；支持 PID 列表、`--address`、`--maxsize`、`--dump-dir` |
| linux.lsof.full | PID、TID、Process、FD、Path、Device、Inode、Type、Mode、Changed、Modified、Accessed、Size；支持 PID 列表、`--files-only` |
| linux.sockstat.full | NetNS、Process Name、PID、TID、FD、Sock Offset、Family、Type、Proto、Source Addr、Source Port、Destination Addr、Destination Port、State、Filter；支持 PID 列表、`--netns` |
| linux.kmsg | facility、level、timestamp、caller、line；兼容 `prb`（5.10+）、`printk_log`/`log`（3.5–5.9）与旧 `log_buf`（<3.5）三代 printk 缓冲区 |
| linux.malfind.full | PID、Process、Start、End、Path、Protection、Hexdump、Disasm、File output；支持 PID 列表、`--hexdump-size`、`--show-all-dirty-pages`、`--maxsize`、`--dump-dir` |
| linux.mountinfo.full | MNT_NS_ID、MOUNT_ID、PARENT_ID、MAJOR:MINOR、ROOT、MOUNT_POINT、MOUNT_OPTIONS、FIELDS、FSTYPE、MOUNT_SRC、SB_OPTIONS；默认按命名空间去重；指定 PID 列表时逐进程输出并增加 PID 列；`--mntns` 筛选命名空间；`--mount-format` 输出简表 |
| linux.pagecache.files | SuperblockAddr、MountPoint、Device、InodeNum、InodeAddr、FileType、InodePages、CachedPages、FileMode、AccessTime、ModificationTime、ChangeTime、FilePath、InodeSize；支持 `--file-type`、`--find`、`--tmpfs-only` |
| linux.bash.full | PID、Process、CommandTime、Command；支持 PID 列表 |
| linux.elfs.full | PID、Process、Start、End、File Path、File Output；支持 ELF32/ELF64、PID 列表与 `--dump-dir` |
| linux.library_list.full | Name、Pid、LoadAddress、Path；支持 PID 列表 |
| linux.ip.addr.full | NetNS、Index、Interface、MAC、Promiscuous、IP、Prefix、Scope Type、State |
| linux.ip.link.full | NS、Interface、MAC、State、MTU、Qdisc、Qlen、Flags |
| threads | PID、Name、TID、ThreadName、Address |
| mountinfo | PID、Name、MountID、ParentID、Device、MountPoint、FileSystem、Flags、Address |
| check_creds | CredAddress、PIDs、Names、UID、EUID |
| dmesg | Index、Message（现代日志的 Index 为 seq） |
| systeminfo | Key、Value；镜像／符号摘要、架构、页大小、重定位、验证状态 |
| elfs | PID、Name、Start、End、Type、Entry、Path |
| bash | PID、Name、Timestamp、Command、Address |
| zsh | PID、Name、HistNum、Started、Finished、Command、Address |
| malfind | PID、Name、Start、End、Permissions、Path、Reason、Preview |
| psxview | PID、Name、Address、Tasks、PIDIndex、ThreadGroup、Reason |
| check_modules | Name、Address、Start、End、ModuleList、Sysfs、Reason |
| check_syscall | Table、Index、Target、Symbol、Owner、Reason |
| check_idt | Index、Address、Symbol、Owner、Present、Reason |
| check_exec | 匿名主程序代码、不可执行代码、映射空隙与主程序文件不一致的线索 |
| tty_check | Name、Address、Symbol、Owner、Reason |
| hidden_modules | Name、Address、Start、End、State、Reason |
| library_list | PID、Name、LoadAddress、Path |
| pidhashtable | Address、PID、TGID、PPID、Name |
| vmcoreinfo | Key、Value |
| ip_addr | Namespace、Interface、MAC、Promiscuous、Address、Prefix、Scope、State |
| ip_link | Namespace、Interface、MAC、State、MTU、Flags |
| check_afinfo | Structure、Member、Address、Symbol、Owner、Reason |
| kthreads | PID、Name、ThreadFunction、Symbol、Owner、Reason |
| netfilter | Namespace、Protocol、Hook、Priority、Handler、Symbol、Owner、Reason |
| tracepoints | Tracepoint、Handler、Symbol、Owner、Reason |
| ftrace | Ops、Handler、Symbol、Owner、Reason |
| ebpf | ID、Name、Type、Address、Function |
| perf_events | PID、Name、Event、Type、Config、Handler、Symbol、Owner、Reason、PMU、ProgName、ProgAddress |
| vmayarascan | PID、Name、Rule、Component、Address、Start、Permissions、Path、Context |
| linux.yarascan / windows.yarascan | Physical、Rule、Component、Context |
| boottime | Key、Value（Unix 秒、UTC、纳秒） |
| pagecache | SuperBlock、Device、FileSystem、Inode、InodeAddress、Mode、Size、CachedPages、Path |
| psstate | PID、Name、State、ExitState、Flags |
| capabilities | PID、Name、Inheritable、Permitted、Effective、Bounding、CredAddress |
| fdsummary | PID、Name、Total、Regular、Sockets、Pipes |
| iomem／ioports | Name、Start、End、Depth、Flags、Address |
| ptrace | Process、PID、TID、TracerTID、TraceeTID、Flags |
| keyboard_notifiers | Address（回调）、Module、Symbol、Priority、NotifierAddress |
| procdump／memdump／elfdump | PID、Name、Start、End、Size、SHA256、File |

### 7.2 与 Volatility 3 的对应

| Zero | Volatility 3 | 解析范围 |
| --- | --- | --- |
| `iomem` | [linux.iomem](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.iomem.html) | 从 `iomem_resource` 遍历资源树，类似 `/proc/iomem` |
| `ioports` | 本项目扩展 | 从 `ioport_resource` 遍历 I/O 端口资源树；ARM64 可能只有少量根资源 |
| `ptrace` | [linux.ptrace](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.ptrace.html) | 包含非组长线程，输出 tracer 与 tracee；无跟踪关系为空表 |
| `keyboard_notifiers` | [linux.malware.keyboard_notifiers](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.malware.keyboard_notifiers.html) | 遍历键盘通知链，显示回调及内核／模块归属 |
| `check_idt` | linux.malware.check_idt | 解码 x86_64 `idt_table` 每个门的处理函数归属；ARM64 明确报告不支持 |
| `tty_check` | linux.malware.tty_check | 遍历 `tty_drivers` 的已打开 TTY，检查行规程 `receive_buf` 归属 |
| `hidden_modules` | linux.malware.hidden_modules | 在模块内存范围内按 `mkobj.mod` 自引用雕刻 `struct module`，报告不在 `modules` 链表中的模块 |
| `pidhashtable` | linux.pidhashtable | 从 PID 索引（IDR xarray 或旧版 pid_hash）列出任务，独立于 tasks 链表 |
| `vmcoreinfo` | linux.vmcoreinfo | 读取 `vmcoreinfo_data`（4.15 起为指针）中的 KEY=VALUE |
| `ip_addr` | linux.ip.addr.full | 遍历 `net_namespace_list`（旧内核只有 `init_net`）中每个网卡的 IPv4／IPv6 地址 |
| `ip_link` | linux.ip.link.full | 每个网卡的 MAC、operstate、MTU 与接口标志 |
| `check_afinfo` | linux.malware.check_afinfo | 4.18 以前检查 `tcp/udp/udplite/raw` 的 `seq_fops` 与 `seq_ops.{start,next,stop,show}`；4.18 起检查 12 个 `*_seq_ops` 全局表 |
| `kthreads` | linux.kthreads | 列出 PF_KTHREAD 任务；布局含 `kthread.threadfn` 时归属线程函数，否则标为 ThreadFnNotInLayout |
| `netfilter` | linux.malware.netfilter | 兼容 `<=4.2 nf_hooks`、`4.3–4.16 netns_nf.hooks`、`>=4.16 per-proto hooks_*`（含 `hooks_decnet`）及 `4.9–4.14` 链式 `nf_hook_entry`，并枚举每张网卡的 `NETDEV INGRESS/EGRESS` 钩子 |
| `tracepoints` | linux.tracing.tracepoints | 遍历内建 `__tracepoints_ptrs` 的已挂接探针；模块自带 tracepoint 未覆盖 |
| `ftrace` | linux.tracing.ftrace | 遍历 `ftrace_ops_list` 至 `ftrace_list_end` |
| `perf_events` | linux.tracing.perf_events | 遍历各进程及工作线程的 `perf_event_list`，附加 PMU 名称及关联 eBPF 程序名与地址 |
| `vmayarascan` | linux.vmayarascan | 使用内置纯 Rust `yara-x` 引擎在可读 VMA 中执行 `--yara-file` / `--yara-rules` 或 `--pattern` 扫描，见 [8.3](#83-内存模式搜索) |
| `linux.yarascan` | yarascan.YaraScan | 无需内核符号，使用内置纯 Rust `yara-x` 引擎扫描物理内存全盘区段，见 [8.3](#83-内存模式搜索) |
| `ebpf` | linux.ebpf | 遍历 `prog_idr`，输出程序 ID、名称、类型与 JIT 入口 |
| `boottime` | linux.boottime | 3.x 用 `-(wall_to_monotonic + total_sleep_time)`，3.17 起用 `tk_core.timekeeper` 的 `offs_real - offs_boot` |
| `pagecache` | linux.pagecache.files | 遍历 `super_blocks` 与 `s_inodes`，输出缓存页数和路径；不导出文件内容 |
| `library_list` | linux.library_list | 列出文件映射中 ET_DYN 共享库（每个路径一次），不读取 ld.so 的 link_map |

### 7.3 解析细节

**进程与内存**

- `psaux`／`envars` 将 `mm.pgd` 经内核页表转换后读取进程用户空间。argv 按 NUL 分隔；内核线程显示 `[名称]`／`KernelThread`。环境变量按第一个 `=` 拆分。argv 与环境区各限 1 MiB。
- `threads` 遍历线程组（含组长）；`psstate` 输出 ISF 中状态、退出状态与标志的原始 64 位值，不套用其他内核的位定义；`capabilities` 读取凭据中的四种 capability 掩码。
- `check_creds` 汇总多个进程共享的 cred 指针，只是核查线索。
- `maps` 遍历 VMA 链表或 maple tree，权限为 `rwx` 加 `s`／`p`，匿名区域显示 `[anonymous]`。单进程 VMA／FD 各限 100 万项。
- `elfs` 检查每个可读 VMA 起始处的 ELF64 EXEC／DYN 头，Entry 为原始 e_entry；`malfind` 列出可执行且可写或匿名的映射及前 32 字节。
- `bash` 与 volatility3 `linux.bash` 一致，限 comm 为 bash／sh／dash 的进程，只扫描与 `start_brk..brk` 重叠的堆映射（缺少 brk 字段或堆映射时退回全部可写映射），用 timestamp 锚定 HIST_ENTRY，再恢复相邻指针数组中无时间戳的命令；结果按时间戳排序，无时间戳的条目按数组顺序排在最后。不读取磁盘历史文件。扫描按页读取，缺页只跳过该页并汇总为诊断，已恢复的条目保留。每进程扫描限 256 MiB，命令字符串合计限 64 MiB，单条限 64 KiB；达到上限时保留已有结果并标记部分结果。旧命令名 `history` 是兼容别名。
- `zsh` 限 comm 以 zsh 开头的进程，扫描范围与按页读取规则同 `bash`。识别 zsh 4.3–5.9 的 64 位 `struct histent`（命令 +8、up／down +24／+32、开始／结束时间 +48／+56、histnum +80）：开始时间须为合理 epoch，且 up 或 down 邻居必须反向指回该条目，再沿相互链接的环形链表补全；补全表等无反向链接的节点和已释放的旧条目不会输出。zsh 在内存中始终记录时间，与 EXTENDED_HISTORY 无关；Finished 为 `[none]` 表示命令尚未结束。按 histnum 排序。不读取磁盘历史文件。别名 `zsh_history`。
- `psaux` 每个任务都输出一行：PPID 与 `linux.psaux.full` 相同（父任务不可读时为 0）；命令行页不可读时 CommandLine 为 `N/A`、Status 为 `Unreadable` 并附诊断，空命令行为 `N/A`／`Empty`，内核线程为 `[comm]`／`KernelThread`。
- `psxview` 对照 tasks、PID hash／IDR 与线程组，非组长线程正常显示 ThreadOnly；`check_modules` 对照模块链表与 module_kset；`check_syscall` 使用 ISF／调试 ELF 的准确表长度，不猜测。

**文件与网络**

- `lsof`／`sockstat` 遍历每个进程的 FD，保留多个进程／FD 对同一对象的引用。路径以进程 `fs.root` 为根跨挂载点解析；伪文件显示 `socket:[inode]`、`pipe:[inode]`、`anon_inode:[名称]` 或 `[tmpfs]/名称`。根目录外的已打开文件显示 `[unresolved]` 并标记部分结果。路径限 1024 层。
- `fdsummary` 按进程汇总 FD（含零 FD 进程），重复引用分别计数。
- `mountinfo` 按进程的挂载命名空间列出挂载点，保留进程关联。
- `netscan` 聚焦进程 FD 引用的 TCP／UDP IPv4／IPv6 socket（含监听与 UDP），同一进程的重复引用合并；Unix、Netlink、RAW 等请用 `sockstat`。
- IPv6 endpoint 为 `[地址]:端口`，端口按网络字节序解析；Unix 抽象名称以 `@` 开头，未绑定为 `[unnamed]`，无对端为 `[none]`。其他 family 只输出基本信息并标注 `UnsupportedFamily`。不扫描隐藏或未被进程引用的 socket。

**内核**

- `dmesg` 支持 Linux 3.2 的旧式 printk 缓冲区（按 `logged_chars`／`log_end` 读取，[内核源码](https://raw.githubusercontent.com/torvalds/linux/v3.2/kernel/printk.c)）与 6.x 的结构化 printk ring，校验提交状态、ID、环绕与记录长度；上限 16 MiB。
- `check_idt`、`tty_check` 与 `check_syscall` 共用代码归属表：内核 `_stext.._etext`、init 代码 `_sinittext.._einittext`（Reason 为 KernelInitText）与已加载模块代码区。
- `hidden_modules` 优先用 ISF 的 `mod_tree` 边界，x86_64 退回 MODULES_VADDR..MODULES_END；ARM64 缺少 `mod_tree` 时只扫描已列出模块的跨度并标记部分结果。扫描读取上限 256 MiB、跨度上限 2 GiB。
- 资源树（`iomem`／`ioports`）的 Start／End 是**物理资源地址或端口号**，End 包含边界；限制 100 万项、1024 层。`ptrace` 的 PID 是 TGID，未关联一端显示 `[none]`。`keyboard_notifiers` 的 Symbol 只按已知内核代码范围内的 ISF 符号定位，否则显示 `[unknown]`。

**通用边界**

读取失败、循环或达到上限都会带 PID／FD／地址诊断并继续读取其他对象，结果标记为部分。ISF 支持嵌套结构、枚举、位域与柔性数组，字段偏移不做猜测。界面转义控制字符，导出保留原始字符串；非 UTF-8 字节转为 Unicode 替换字符。

### 7.4 Dump

- `procdump`：只导出所选 PID 的可读 VMA；可同时指定 `--start`／`--end` 限制范围。
- `memdump`：必须提供 `--start`、`--end`，地址接受十进制或 `0x` 十六进制，End 不包含在内。
- `elfdump`：导出起始处有有效 ELF 标识的可读 VMA，保留原始字节，不重建磁盘 ELF。

必须显式指定 `--pid` 与 `--dump-dir`，缺少时在读取镜像前报错，**绝不默认转储全部进程**。每次最多 256 MiB；输出目录带插件、镜像 SHA256、PID 与运行时间，重复执行不覆盖上次证据。清单含文件路径、虚拟地址与文件 SHA256。文件原子提交，缺页／取消不留下半截文件，也不补零伪造缺失字节。Dump 不使用结果缓存，证据文件由用户管理。

### 7.5 页表与架构

TUI 中选用镜像后按 `J` 打开独立的内核诊断。报告显示镜像格式、物理范围、完整内核身份、精确符号及校验结果，失败证据也能保留；按 `r` 重跑，`e` 导出 JSON／TXT。诊断只用本地符号，不联网，不替换当前插件结果，详见 [内核诊断](tui.md#内核诊断)。

- x86_64：四级页表，4 KiB／2 MiB／1 GiB 页，字段偏移来自 ISF。页表候选由物理 banner 与符号地址差定位；KASLR 偏移从物理 `init_task.real_parent` 自指针推导，再验证完整 banner、`init_task` 与双向链表。支持高物理地址的 LiME（未压缩的 AVML 输出使用该格式）。不支持五级页表。KASLR 有合成回归测试，尚未对 Debian 6.12 实际镜像验收。
- ARM64：4 KiB 页，39／48-bit VA 的四级／三级页表与 block 映射；ISF 需提供准确的内核配置元数据，已验收 Kali 6.8.11-arm64（48-bit）。

x86_64 页表候选若通过完整 banner、PID 0 与 swapper 校验，但进程链表校验失败，错误会列出 `init_task`、`tasks_offset`、`head`、`next`、`prev`、`next.prev` 和 `prev.next`；回指页面无法读取时同时保留读取错误。此类信息用于区分字段偏移、缺页及采集一致性问题，不代表候选已通过验证。镜像摘要与符号匹配的复用提示也不表示页表已验证。

## 8. Windows 要点

Windows 插件与样本验收见 [兼容矩阵](compatibility.md)。

### 8.1 微软符号 404

精确 PDB 下载返回 HTTP 404 时，程序自动查询 Volatility 官方 Windows 符号 ZIP 中的精确 ISF：用 HTTPS Range 读取目录与目标条目，不整体下载约 801 MiB 的包。校验成功后保存来源记录，之后可离线复用；任务日志可看到兜底过程。官方包也没有对应身份时需要导入精确符号；超时或服务暂不可用可以重试。

### 8.2 恶意检测线索

以下插件在 CLI、TUI 与 MCP 中同名，均支持 PID 筛选。

| 插件 | 检查逻辑 | 输出重点 |
| --- | --- | --- |
| `windows.ldrmodules` | 对照映射中带 MZ/PE 签名的基址与 PEB 加载、初始化、内存三条链表（native／WOW64） | InLoad、InInit、InMem 为 true／false／unknown；缺项标记 MissingLoaderEntry |
| `windows.hollowprocesses` | 对照 PEB.ImageBaseAddress 与 EPROCESS.SectionBaseAddress，检查主程序与 DLL 的 VAD 属性 | 基址不一致、私有映像、非 PAGE_EXECUTE_WRITECOPY、主程序 VAD 缺失 |
| `windows.suspicious_threads` | 查找活动线程 StartAddress／Win32StartAddress 所属 VAD | 私有内存或非 PAGE_EXECUTE_WRITECOPY；保留 TID、地址、路径与原因 |
| `check_exec`（Linux） | 检查 `mm_struct.start_code/end_code` 覆盖的 VMA，核对执行权限、文件 backing 与 exe_file 的 inode | 匿名主程序代码、不可执行代码、映射空隙、主程序文件不一致 |

```sh
zero --offline analyze --image /evidence/windows.raw --symbols /evidence/nt.json.xz \
  --plugin windows.ldrmodules --pid 1234 --output exports/ldrmodules.json
zero --offline analyze --image /evidence/linux.raw --symbols /evidence/kernel.json.xz \
  --plugin check_exec --pid 1234 --output exports/check-exec.json
```

这些是需要核查的结构异常，**不是恶意判定**：合法 JIT、手动映射、加载／退出状态与采集时的对象变化都可能触发。主程序本就不在初始化链表中，单独 InInit=false 不标记隐藏；链表不完整时未见基址为 unknown。线程检查跳过系统进程、已退出进程、已终止线程、零地址与内核地址。WOW64 主程序基址不与 native SectionBaseAddress 比较。Linux 以 inode 交叉核对文件，不读取磁盘文件内容。

实现参考 [Volatility 2 恶意检测命令](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference-Mal) 与 Volatility 3 的 [ldrmodules](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/malware/ldrmodules.py)、[hollowprocesses](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/malware/hollowprocesses.py)、[suspicious_threads](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/malware/suspicious_threads.py) 的交叉视图思路。新增检测由合成样本验证；`check_exec` 另以 Debian 3.2 样本完成 PID 1 的离线验证（完整结果、0 条线索）。真实恶意样本的检出率尚未验证。

### 8.3 内存 YARA-X 规则与字节模式搜索

Zero 内置纯 Rust `yara-x` 规则引擎（支持 `pe`、`elf`、`math`、`hash`、`string`、`time` 模块，无外部动态库依赖，具备单块超时、命中上限与可取消保护），覆盖物理层与进程层扫描：

- **物理全盘扫描**（无需 OS 符号，连续大区段支持多线程并行扫描）：`linux.yarascan`（别名 `yarascan`，对 Windows 镜像自动映射为 `windows.yarascan`）与 `windows.yarascan`
- **进程虚拟内存扫描**（均支持 `--pid` 与 `--pids` 前置多 PID 过滤，以及页表空洞稀疏跳过）：`linux.vmayarascan`（VMA）与 `windows.vadyarascan`（VAD）

四者均接受以下四选一输入（互斥）：

- `--yara-file <PATH>`：本地 `.yar` / `.yara` 规则文件，或包含规则文件的目录（自动递归加载）
- `--yara-rules <SOURCE>`：内联 YARA 规则源码
- `--yara-library` 或可重复的 `--yara-set <名称>`：分别使用全部已启用的规则集，或使用点名的已启用规则集。两个选项互斥。
- `--pattern <PATTERN>`：轻量字面量或十六进制字节模式。

使用规则输入（`--yara-file`、`--yara-rules` 或规则库，不支持 `--pattern`）时，还可配合以下可选参数：

- `--yara-var <KEY=VALUE>`：可重复指定 YARA 外部全局变量（`define_global`），支持自动识别 `true`/`false` 布尔、十进制整数与字符串，或使用 `bool:`/`int:`/`str:` 前缀显式指定类型（例如 `--yara-var threshold=10 --yara-var env=str:123`）。
- `--yara-tag <TAG[,TAG...]>`：按规则标签过滤命中（逗号分隔或重复指定，命中规则携带任一指定标签即保留，未匹配标签不占用命中上限）。

命中规则携带的 `tags` 与 `meta`（含整数、浮点、布尔、字符串、非 UTF-8 字节的 `hex:...` 及重复键数组）会自动保留在结果的 `kernel_identity.yara_rule_metadata` 中（不影响既有 4 列／9 列结果表结构），同时支持 JSON 导出、MCP 响应与 TUI 行详情展示。相同源码／规则库清单与外部变量在同一进程内会通过有界 LRU 缓存复用编译产物。

| 写法 | 含义 |
| --- | --- |
| `文本` 或 `text:文本` | UTF-8 字节 |
| `wide:文本` | UTF-16LE |
| `hex:4d5a??00` | 十六进制，`??` 匹配任意单字节，空白忽略 |

模式长度 1–256 字节，至少含连续 2 个确定字节。TUI 在参数表单（`P`）的“搜索模式”字段输入，MCP 的 `zero_analyze` 接受 `pattern`。

```sh
zero analyze --image images/linux-sample-1.bin.gz --symbols symbols/linux.zip \
  --plugin vmayarascan --pattern /bin/bash --output exports/bash-strings.csv
zero analyze --image images/WinDump/WinDump.mem --plugin windows.vadyarascan \
  --pid 7688 --pattern hex:4d5a9000 --output exports/explorer-mz.csv
```

**规则库管理**

```sh
zero yara add endpoint ./rules/endpoint
zero yara add signatures ./rules/signatures.yar
zero yara list
zero yara check endpoint --json
zero yara check
zero yara disable signatures
zero yara enable signatures

zero analyze --image image.raw --plugin linux.yarascan --yara-library --output hits.json
zero analyze --image image.raw --plugin linux.yarascan --yara-set endpoint --yara-set signatures --output hits.json
zero yara remove signatures
```

规则集名称由英文字母、数字、下划线或连字符组成，必须唯一。新登记会立即启用。登记单个规则文件时会拒绝硬链接，登记目录时由校验检查其中的规则文件及其 include。规则库把路径、启用状态和最近一次校验记录原子保存到项目的 `.zero/rust/yara-library.json`。清理缓存会保留登记文件及其 `yara-library.lock`。添加和移除只更新登记信息，规则文件仍保留在原路径。所有 `zero yara` 子命令均可用 `--json` 获取结构化结果。

`zero yara check` 校验全部规则集，包含已停用的规则集。校验记录包括规则数、文件数、编译产物的 SHA-256、源文件标识、大小、修改时间和内容 SHA-256、错误或警告及校验时间。任一规则集校验失败时，CLI 输出报告后返回非零状态。分析使用当前源文件编译一次，启用缓存时，首次成功编译及来源内容发生变化时会尝试记录指纹。后续分析报告与最近一次成功校验或已记录的分析相比的变化。使用 `--no-cache` 时，分析仅读取已有指纹。基线无法保存时，分析仍返回扫描结果并附提示。规则库结果缓存同时核对编译摘要和各规则集的源文件相对路径及内容摘要。分析导出和 MCP 快照的二次导出会保护本次使用的规则库源文件。报告、结果和转储导出均保护规则库登记和锁文件。Rule 列以 `规则集名称:规则名` 显示，来自不同规则集的同名规则各自保留。未启用任何规则集、点名的规则集缺失或停用、规则集内没有可用规则都会报错。

目录递归加载 `.yar` 与 `.yara`，跳过符号链接。单次编译最多读入 1024 个文件，单文件最大 16 MiB，总大小最大 64 MiB，目录深度和 `include` 嵌套各最多 16 层。规则库中的 `include` 先相对当前文件解析，再回退到规则集根目录（登记的是文件时，根目录为其父目录）。只允许根目录内的普通文件，拒绝绝对路径、盘符、UNC 路径、任何 `..` 路径组件、符号链接、多重硬链接和循环引用。被包含文件也计入限额与指纹。

MCP 提供 `zero_yara_library_list`、`zero_yara_library_add`、`zero_yara_library_remove`、`zero_yara_library_set_enabled` 和 `zero_yara_library_check`。分析工具 `zero_analyze` 使用 `yara_library: true` 或 `yara_sets: ["endpoint", "signatures"]` 选择规则库输入，支持 `yara_vars`（键值对象，值为字符串／整数／布尔）和 `yara_tags`（字符串数组），`linux.vmayarascan` 与 `windows.vadyarascan` 同时接受 `pids` 多 PID 过滤，命中规则的标签与元信息通过 `kernel_identity.yara_rule_metadata` 返回。

TUI 按 `4` 打开规则页管理本地规则库（`a` 导入、`Space` 启用／停用、`t` 校验当前、`T` 校验全部、`Delete` 二次确认移除且不删除源文件、`r` 刷新、`C` 复制详情、`d` 弹窗查看完整警告与编译错误）。在分析页对四个 YARA 扫描插件按 `P` 打开参数表单，可选择“不使用／全部已启用／指定规则集（多选）”，与搜索模式、规则文件、内联源码四选一；规则库为空或无启用项时可一键跳转规则页。规则集或源文件变化后，TUI 会在后台异步核对并标出旧规则结果，按 `Ctrl+R`／`R` 由引擎重新分析，来源变化诊断与基线提示可在 `v` 诊断详情中查看。

扫描逐页读取，支持重叠命中和跨相邻可读页的命中。每进程最多读取 256 MiB 驻留数据，结果最多 100,000 条，超过 1 GiB 的单个区域（如 CFG 位图保留区）跳过。不可读页、跳过的区域以及因上限而提前停止的扫描都会标记为部分结果，并保留已收集的命中。Context 列给出命中处起最多 32 字节的十六进制与可打印文本。实测 Debian 3.2 搜索 `/bin/bash` 得到 157 处命中。Windows 10 15063 的 explorer.exe（PID 7688）搜索 `hex:4d5a9000` 得到 261 个 PE 头。

### 8.4 凭证提取（hashdump／lsadump／cachedump）

三个插件对齐 Volatility 3 的同名命令，算法逐行对照 vol3 源码实现（bootkey 四 class 置换、SAM F 值 hbootkey、V 值 `+0xCC` 布局、LSA key、DCC 缓存），全部原生 Rust，不调用任何外部工具：

| 插件 | 输入 hive | 输出 |
| --- | --- | --- |
| `windows.hashdump` | SAM + SYSTEM | User、RID、LM、NT（可直接进 John / hashcat 3000／1000 格式） |
| `windows.lsadump` | SECURITY + SYSTEM | Name、Text、Hex、Size（LSA Secrets，含机器账户、DPAPI、NL$KM 等） |
| `windows.cachedump` | SECURITY + SYSTEM | User、Domain、DomainName、Iterations、DCC（`$DCC2$10240#用户#哈希`，hashcat 2100；XP 为 `$DCC$` mscash v1） |

```sh
zero --offline analyze --image images/WinDump/WinDump.mem --symbols symbols/nt.json.xz \
  --plugin windows.hashdump --output exports/hashdump.json
```

行为要点：

- SAM／SECURITY hive 优先在 Registry 进程地址空间解析，缺失时回退内核映射；两种视图都读不到的 hive 会降级为零行并给出诊断，不输出猜测值。
- 同时支持 Vista+（F 值 revision 3：AES-128-CBC；LSA：PolEKList AES-256 逐块；缓存：AES-128-CBC 链式）与 XP／2003（revision 2：RC4+MD5；LSA：PolSecretEncryptionKey；缓存：RC4+HMAC-MD5）两套算法。样本布局超出已知 revision 时报诊断而不是猜哈希。
- 空密码输出公认常量（LM `aad3b435b51404eeaad3b435b51404ee`、NT `31d6cfe0d16ad965ba83311e42d07d64`）。
- 这是普通分析插件：完整结果可缓存；对域控／加入域的样本 cachedump 才有条目，独立工作站通常为空表。

### 8.5 Windows 转储（vaddump／dlldump／moddump／dumpfiles）

| 模式 | 目标 | 每个输出的文件 | 关键列 |
| --- | --- | --- | --- |
| `--mode vad` | 所选进程的**全部** VAD（不做可读过滤，语义对齐 vol3 vaddump 而非 procdump；读不出的段逐段诊断并跳过） | `windows-vad-pid<PID>-<start>-<end>-<摘要>.bin` | Start、End、Size、Protection、Private、Path、SHA256、File |
| `--mode dll` | 进程模块列表中的全部 DLL | `windows-dll-pid<PID>-<模块名>-<基址>-<摘要>.pe` | Module、Base、Size、View、SHA256、File |
| `--mode module` | `PsLoadedModuleList` 全部内核模块（**无需 PID**） | `windows-mod-<模块名>-<基址>-<摘要>.pe` | Module、Base、Size、Path、SHA256、File |
| `--mode files` | 进程句柄表 File 对象与文件映射 VAD 的**驻留缓存内容**（DataSection `.dat`／ImageSection `.img`；与 vol3 dumpfiles 同源的 ControlArea／Subsection／PTE 路径，SharedCacheMap 视图不提取） | `windows-file-pid<PID>-<FileObject>-<摘要>-<文件名>.dat|.img` | PID、Cache、FileObject、FileName、Size、Pages、SHA256、File |

- DLL／内核模块按 PE 节表重建（`reconstruct_pe`），与 `pedump` 同一套逻辑：节间空洞补零、缺页报错，绝不伪造缺失字节；模块基址处无 MZ 头时跳过并记录诊断。
- `--mode dll|module` 的 `--start` 是可选的**精确基址选择器**（只转储该基址的模块），不接受 `--end`；`--mode vad` 的 `--start`／`--end` 是可选的相交过滤。
- 单次转储总量上限 256 MiB；文件名中的模块名净化为 `[A-Za-z0-9._-]`（其余替换 `_`，截 64 字符）。
- `--mode files` 按文件偏移稀疏写出：缺失页留洞、洞补零计入哈希（与 vol3 一致）；Segment 回指／尺寸校验失败的文件对象逐个诊断并跳过，管道与网络设备对象（非磁盘）不提取。同一 FILE_OBJECT 的句柄与 VAD 两个来源只导出一次。该模式不接受 `--start`／`--end` 地址范围。
- minidump 容器样本（`user_minidump`）不提供 VAD 树、内核模块列表与文件缓存结构，这四个模式会明确拒绝而不是输出空结果。

### 8.6 线程池扫描（thrdscan）

`zero analyze --plugin windows.thrdscan` 扫描 `Thre`／`Thrå` 池标签恢复 `_ETHREAD` 对象，含已退出或脱离线程链表的线程；候选要求 CID 两项非零、可整除 4 且在 PID 上限内，链表与起始地址落在内核地址空间。输出 Physical、Address、PID、TID、StartAddress、Win32StartAddress、CreateTime、ExitTime；老结构（含 `ThreadsProcess` 字段）的 CreateTime 按 vol3 语义右移 3 位，超出合理范围的时间值为空。实测 Server 2012 psexec 样本恢复 149 个线程。

## 9. 设置、缓存与运行数据

### 9.1 设置

`.zero/rust/settings.json`，省略的字段使用默认值：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `image_dir`／`symbols`／`export_dir`／`history_dir` | `images`／`symbols`／`exports`／`exports` | 文件选择器与导出的默认目录，启动时创建；`~/` 展开为用户目录 |
| `page_size` | `0` | 每页行数，0 为自动填满（旧版固定行数首次迁移为自动） |
| `enable_cache` | `true` | 成功结果缓存与导出记录 |
| `remote_symbols` | `true` | 在线符号匹配；`o` 切换后立即保存，并对之后的所有任务生效 |
| `theme` | `auto` | 界面主题：`auto`（跟随终端背景）、`slate`、`light`、`solarized`、`phosphor`、`contrast`；未知值回退默认 |
| `symbol_repository` | `https://github.com/Abyss-W4tcher/volatility3-symbols` | 远程符号仓库，只接受 `https://github.com/<所有者>/<仓库>`，可附加 `/tree/<分支>`（默认 `master`）。仓库需与默认仓库结构相同：`banners/banners_plain.json` 索引，ISF 为仓库文件或该仓库的 Releases 资产。每个仓库的索引分开保存，下载链接必须属于当前设置的仓库 |
| `github_access` | `auto` | GitHub 索引／符号下载线路：`auto` 直连失败后尝试 gh-proxy.com，`direct` 仅直连，`gh-proxy` 直接使用代理；可在设置页“GitHub 下载”切换，离线模式仍禁止联网 |
| `reuse_recorded_digest` | `false` | 关闭时每个新会话选用镜像时完整读取镜像校验内容摘要。打开后，镜像文件元数据（设备、inode、大小、修改／变更时间）与 16 处共约 1 MiB 的内容抽样都与上次记录一致时，复用上次的摘要；记录时文件刚被修改（不足 2 秒）的不复用 |
| `resources` | — | 页表、扫描与快照预算，见 [开发文档](development.md#资源预算) |

只读取这一个设置文件，不读取或执行旧 Python 配置。资产清单与选择记录保存在 `.zero/rust/workspace.json`。

### 9.2 缓存页

![缓存页](assets/cache.svg)

`3` 或 `c` 打开。左侧是缓存范围及各自的文件数与大小，右侧是所选范围的文件（最新在前），下方是所选条目的详情。

**分析结果按镜像分组**：每个镜像一行标题（`▾ Win11Dump.mem · 当前镜像  12 项 · 3.2 MiB`），其下是该镜像的结果，每行显示插件、行数和完整／部分。分组依据是结果写入时记录的镜像 SHA256，不是文件名：同一镜像换了路径仍在同一组；同一路径的文件被改写后，旧结果单独成组并标“文件已变化，结果属于旧内容”；不在资源库中的镜像标“不在资源库”。标题行上 Enter 折叠／展开，Delete 删除该镜像的全部结果（不触碰镜像文件）。旧版本写入的结果没有记录镜像，归入“未记录镜像（旧版缓存）”；下次读取它们时会补记镜像并移入对应分组。

| 范围 | 内容 |
| --- | --- |
| 分析结果 | 完整与部分的分析结果，按镜像分组；键包含镜像 SHA256、ISF SHA256、插件与引擎版本 |
| 导出记录 | 每次导出的元数据与本地副本 |
| 识别信息 | banner 候选与物理地址，避免重新摘要与扫描 |
| 解压镜像 | gzip 镜像的解压副本与校验 |
| 符号／构建缓存 | 索引、下载的 ISF、本地生成符号的构建目录 |
| 进程转储 | 旧版缓存目录中的转储片段（新 Dump 输出到用户指定目录，不在此列） |

`x` 清理勾选范围，Delete 删除条目／组；←／→ 或 Tab 切换两列，鼠标首次点击高亮、再次点击执行。清理与删除都需要再按一次确认，移动选择即撤销。默认勾选分析结果与识别信息。会话持有共享锁，清理使用独占锁，其他会话正在分析时明确拒绝。只删除缓存清单内的文件，不跟随符号链接；设置、项目清单、原始镜像／符号与用户导出始终保留。清理解压镜像或符号缓存后需要重新准备。

### 9.3 导出记录

`enable_cache` 为 true 时，TUI 的 `e` 与 CLI 的 `--output` 每次成功导出都会写入 `.zero/rust/exports/`：

- 一条记录：导出位置、插件、行数、完整性、诊断数、banner 与符号；
- 一份导出文件的本地副本：写入前后各计算一次 SHA256，重新打开时再校验。

同一路径的相同内容只记录一次。重新打开的记录标记为历史结果，不进入成功缓存；导出文件被移动或删除后仍可打开。清理“导出记录”只删除记录与副本，不删除导出文件。

### 9.4 准备与复用

- gzip 镜像流式解压到 `.zero/rust/`，解压完成并校验后才原子提交；取消与损坏输入不产生完成标记。
- 摘要、Linux banner 与 Windows RSDS 签名在同一轮流式读取中收集，跨块与连续 LiME segment 边界仍能识别；首次导入只读一遍镜像。识别结果原子保存到 `.zero/rust/identification/`，再次选用相同镜像时检查文件元数据，并重读缓存位置的完整 banner 和每个 RSDS 签名，无需全镜像扫描。
- 本机（2 核、3.6 GB 内存、磁盘约 150 MB/s）测量 3.6 GB 的 Win11 样本：首次选用约 45 → 25 秒（读取一遍镜像受磁盘速度限制），再次选用约 21 → 1 秒。镜像比内存大时系统无法把它留在页缓存中，所以每次全镜像读取都按磁盘速度计。
- 每个新会话在选用镜像时校验完整内容摘要（后端 `verify` 任务），分析复用这次校验；同一会话复用已验证的镜像、banner 与页表，源文件或符号元数据变化后重新准备。
- Windows 的内核 PDB 签名位置与已验证的 DTB／内核基址也记录在识别缓存中，**只在本会话重新计算的内容摘要一致时**使用：签名逐个重新读取，DTB／基址重新执行完整验证（PE 架构与 PDB 身份、System 进程、进程链表两侧邻居、System DTB 映射内核），任何一项失败都回到全镜像扫描。3.6 GB 的 Win11 样本因此从 79 秒降到 18 秒（剩余时间是必需的摘要计算），结果与诊断不变。部分结果保存在单独的部分结果缓存，下次直接读取。
- 结果缓存键包含镜像 SHA256、ISF SHA256、插件与引擎版本（版本常量见 `src/lib.rs` 的 `ENGINE_VERSION`）；只缓存完整结果，旧版本缓存保留但不再复用。不同内容的同名镜像不会共用结果，不用时间或 MD5 判断有效性。

### 9.5 缓存存放在哪里

缓存都是 `.zero/rust/` 下的文件，重启后仍然有效；内存中的只是本次会话的加速，退出即释放。

| 位置 | 内容 | 何时使用 |
| --- | --- | --- |
| `<键>.result.json` | 完整的插件结果，键是镜像 SHA256 + ISF SHA256 + 插件参数 + 引擎版本；文件开头记录镜像 SHA256、分析路径、插件、行数与诊断数，缓存页据此分组而不读取全部行 | 任何会话再次运行同一插件时读取（状态栏显示“缓存读取”） |
| `<键>.partial.json` | 部分结果及其全部诊断，键同上 | 同上；读取后仍标为“部分”，缓存页归入“分析结果” |
| `symbols/banners_plain-<仓库摘要>.json` | 自定义符号仓库的远程索引，每个仓库一份 | 设置了 `symbol_repository` 时 |
| `identification/<路径摘要>.json` | 镜像的 banner／PDB 签名位置、内容摘要和已验证的 Windows 内核定位 | 再次选用同一镜像时，元数据不变则复用 |
| `<摘要>.image` | gzip 镜像解压后的副本 | 分析 gzip 镜像时 |
| `symbols/banners_plain.json` | 远程符号索引 | 打开“远程索引”与精确匹配时 |
| `symbols/isf/` | 下载或生成的符号 | 匹配与分析 |
| `exports/` | 导出记录与导出文件副本 | 缓存页重新打开 |
| `settings.json`、`workspace.json` | 设置与资产清单 | 始终保留，清理缓存不会删除 |

只在内存中的部分：已打开的镜像、解析后的 ISF、验证过的页表、页表翻译与扫描结果（预算见[开发文档](development.md#资源预算)），以及界面里本次会话显示过的结果（切回时显示“本次会话已加载，未重新运行”）。部分结果写入 `<键>.partial.json`，不写入 `result.json`。

五轮交替热缓存测量：Kali 2 GiB 完整准备中位数 3.740 → 3.599 秒；Debian gzip 1.177 → 1.146 秒。同一会话重跑 pslist 约 2–3 ms。可用 `cargo run --release --example benchmark_image -- images/kali.raw` 复测。

## 10. 验收基线

```sh
make check           # fmt、Clippy、合成数据／界面测试、release 构建
make acceptance      # Debian 3.2 + Kali 6.8.11 ARM64，强制重新分析并比对固定基线
ZERO_TEST_IMAGE=/path/sample.bin.gz ZERO_TEST_SYMBOLS=/path/linux.zip make acceptance
```

测试符号为 `symbols/linux.zip` 与 `symbols/kali-6.8.11-arm64.json.xz`；大镜像与符号包不提交仓库，普通 `cargo test` 不依赖它们。

### Debian 3.2.0-4-amd64

基线包含 **133 个进程（不含 PID 0）与 79 个模块**。`tests/fixtures/debian-3.2.json` 固定全部字段、页表地址与镜像摘要，验收同时检查链表闭合与父子关系无环。进程字段与 Volatility 3 参考输出逐项交叉验证，完整字段另经独立只读页表解析核对。测试 ZIP 中 CentOS 2.6.18 成员的 banner 无效，界面详情会明确显示；Debian 成员可精确匹配和分析。

| 插件 | 行数 | 完整性／诊断 |
| --- | ---: | --- |
| psaux | 133 | PID 1、2344 的 argv 用户页缺失，以 N/A／Unreadable 保留并附诊断，部分结果 |
| envars | 1411 | PID 1、2344 的环境用户页缺失，部分结果 |
| maps | 14045 | PID 2388、2974、3482 共 135 个映射路径位于进程根目录外，部分结果 |
| lsof | 1293 | 上述三个进程共 10 个 FD 路径位于根目录外，部分结果 |
| sockstat | 455 | 完整；含 Unix、IPv4／IPv6 TCP／UDP 与其他 family |
| banners | 1 | 完整；物理地址 0x1400070 |
| pwd／pscred／psstate／capabilities | 133 | 完整 |
| threads | 316 | 完整 |
| mountinfo | 1454 | 完整 |
| check_creds | 0 | 完整；无跨进程共享 cred |
| dmesg | 1445 | 完整 |
| fdsummary | 133 | 继承 lsof 的 10 条路径诊断，部分结果 |
| elfs／malfind | 2419／84 | 缺页导致的部分结果 |
| bash | 27 | 完整；只扫描堆，按时间戳排序 |
| psxview／check_modules／check_syscall | 316／79／312 | 完整 |
| check_idt | 256 | 完整；244 KernelText、12 KernelInitText |
| tty_check／hidden_modules | 7／0 | 完整 |
| pidhashtable／vmcoreinfo | 316／47 | 完整 |
| ip_addr／ip_link | 4／2 | 完整；lo 与 eth0 |
| check_afinfo／kthreads | 30／39 | 完整；3.2 无 threadfn |
| netfilter／tracepoints／perf_events | 0／0／0 | 完整；未加载模块、202 个 tracepoint 均未挂探针 |
| boottime | — | 完整；2014-06-24 10:22:33 UTC |
| pagecache | 21586 | 完整 |
| iomem／ioports | 116／65 | 完整 |
| library_list | — | 用户页缺页，部分结果 |
| ftrace／ebpf | — | 3.2 上明确报告不支持 |

新增插件的全字段基线为 `tests/fixtures/debian-3.2-extended.json`：固定行数、列、全部行的 SHA256 与完整诊断，不提交环境变量明文。既有插件的输出字段经 `tests/reference/debian.py` 独立只读解析器逐项核对：

```sh
python3 tests/reference/debian.py --image .zero/rust/910f272e5eeecdbf229e648d7b136a6722a11a5000f3995647364339417dfddd.image --symbols symbols/linux.zip
```

### Kali 6.8.11 ARM64

`tests/fixtures/kali-6.8.11-arm64.json` 包括 169 个组长进程、411 个线程、110 个模块、689 条 FD socket 与 462 项 syscall。maps=19529、lsof=1646、elfs=3629、malfind=92 为部分结果（路径在进程根目录外、用户缺页，以及采集工具 PID 32043 的 maple 节点已删除），均有固定诊断。bash=0（没有 Bash 进程）与 check_creds=0 是正常空结果。iomem=50、ioports=2；两个样本的 ptrace、keyboard_notifiers 均为 0。基线只提交行摘要与诊断。

`tests/reference/verify_inspect.py` 是独立只读的标准库解析器，可逐字段核对 `examples/verify_samples.rs` 的导出：

```sh
cargo run --release --example verify_samples -- images/kali.raw "$ISF" /tmp/kali-
python3 tests/reference/verify_inspect.py --image images/kali.raw --symbols "$ISF" --results-prefix /tmp/kali- --modern
```

这些已知缺页与根目录外引用都由验收明确断言，不能靠忽略诊断变成“完整”。普通测试还覆盖独立页表与跨页区域、空值、内核线程、限制／缺页、VMA 循环、跨挂载根路径、FD 空槽／重复引用、网络字节序、Unix 名称与 ISF 类型。


模块跨视图（独立读取链表、sysfs 和模块内存对象；缺失视图保留诊断）：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.modxview --plain-taints --output modules.json
```

省略 `--plain-taints` 时输出描述性 taint 名称。完整差分验收边界见
[Volatility 对齐进度](volatility-parity.md)。


Linux 模块 ELF 重建（当前支持 x86_64）：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.module_extract --base 0xffffffffa00230f0 \
  --dump-dir exports/module-elf --output module-elf.json
# 等价入口：dump --mode kernel-module --base ADDRESS，无需 PID。
```

Base 是 `struct module` 地址，可从 Modxview 的 Address 列获取；不是 lsmod 的模块代码起点。
输出基于驻留节与符号表重建，与固定 Volatility 参考格式一致；节尺寸与索引属于重建启发式，
不等同原始磁盘 .ko。缺页按该格式补零，结果标为部分，并在 `kernel_identity.module_extract`
记录内存地址、文件偏移、长度及文件 SHA256。符号表不可读则不发布文件，不覆盖已有文件。


运行时符号枚举：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.kallsyms --core --modules --output kallsyms.json
```

不指定来源时枚举 core、modules、ftrace、bpf；也可任意组合 `--core`、`--modules`、
`--ftrace`、`--bpf`。来源无法读取时保留其他来源并标记部分；导出状态无法确认时留空，
不会填成 false。名称流损坏时可用独立 markers 跳至下一块，同时记录跳过的索引范围。
相对地址配置由独立 ISF 地址确认。当前读取 64 位内核，相关验收边界见
[Volatility 对齐进度](volatility-parity.md)。


物理任务扫描：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.psscan --output psscan.json
```

扫描 ISF 中 `_sched_class` 符号的重定位指针，按物理命中位置还原任务对象，独立于
`init_task.tasks`。输出同 PID 的不同物理对象，不按 PID 合并；父对象按内核虚拟地址读取。
当前支持 64 位内核。任务字段按参考规则验证：0 < TID < 65535，exit_state 属于
0/16/32/48。字段符合规则不单独证明任务当前活动，也不能把额外命中直接认定为隐藏进程。

公共扫描器分块读取捕获的物理区段，支持物理连续但文件不连续的 LiME 区段；空洞不补零、
不跨洞拼接。`kernel_identity.physical_scan` 记录覆盖、候选及父对象读取状态。
扫描最多处理 100 万次命中，输出文本最多 128 MiB；父对象缓存最多 65536 项、读取最多
64 MiB。缺页、不可读候选或达到上限均保留诊断并标为部分结果。不可读父对象按参考规则
显示 PPID 0，同时明确提示这不证明没有父进程。


物理套接字扫描：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.sockscan --output sockscan.json
```

`linux.sockscan` 是同一入口的别名。该插件扫描捕获的物理区段，使用 file-ops 与
sock destructor 两个独立来源，不依赖进程文件描述符列表。file-ops 命中按
file → dentry → inode → socket_alloc → socket.sk 追踪，指针目标在内核虚拟层读取，
最后转换成物理 sock 地址。按固定参考的来源键去重，因此同一物理地址可能保留重复行，
而首个 file-only 候选会影响后续文件来源记录。

解码 Unix、IPv4/IPv6、Netlink、Packet、Vsock、XDP、Bluetooth，并读取 socket/reuseport
的 cBPF/eBPF 过滤器信息。IPv6 字节按固定参考的原始层读取；镜像家族与宿主
AF_INET6 常量不一致，或原始层缺少目标地址时，端点显示 N/A。这不证明 socket 没有 IPv6 地址。Unix 空字符串
和 N/A 不混同。Packet 设备名按 init_task 所在网络命名空间解析。缺少某个家族类型时
保留可读的通用字段；字段不可读、来源不可用、候选读取失败或资源上限均标记部分结果。
IPv6 端点不可读时仍保留其余已读字段，并记录字段诊断。

当前仅支持 64 位内核；共享扫描上限为 100 万次命中、128 MiB 输出文本。扫描覆盖与来源
计数位于 `kernel_identity.physical_socket_scan`。扫描对象可能是活动、已关闭或残留对象，
更多命中不单独证明隐藏连接。与固定参考的完整默认对照及局部验收范围见
[Volatility 对齐进度](volatility-parity.md)。


VMA 字节正则扫描：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.vmaregexscan --pattern '(?<=/bin/)sh' \
  --pids 1,2344 --maxsize 128 --output regex.json
```

`linux.vmaregexscan` 为别名；`--pid` 可选择一个进程，`--pids` 可逗号分隔或重复指定列表，
二者取并集。当前列表参数供本插件与 PsCallStack 使用；在扫描前按任务 TGID 筛选。TUI 参数面板接受逗号或
空格分隔的 PID，保留正则开头和结尾的空格；MCP `zero_analyze` 接受 pattern/pids/maxsize。
模式和 PID 列表、上下文长度均参与缓存身份。

PCRE2 在本地对原始字节匹配，无 Python 运行时。支持分组、前后查找、命名组与反向引用；
搜索默认 DOTALL。参照固定 Volatility，显示时从命中位置读取上下文，使用未默认启用
DOTALL 的锚定正则重新匹配；能匹配则显示匹配字节，否则显示全部上下文。默认上下文为
128 字节，`--maxsize` 接受 1..4096。Text 按 UTF-8 替换解码，Hex 保留原始字节的空格分隔
十六进制。空正则和零宽匹配受相同结果上限约束。

扫描所有 VMA 并合并相邻范围，不因缺少 VM_READ 标志跳过。16 MiB 分块、4 KiB 重叠，
与参考的有限跨块模型一致；缺页切断匹配，绝不补零搜索。输出上下文按参考允许补零，但
不可读字节单独记录并标记部分结果。每进程最多读取 256 MiB 驻留数据、尝试 100 万次页面
读取；全局最多 10 万行、128 MiB 输出文本。每次正则执行最多 10 万步回溯计数、1000 深度、
8 MiB 匹配堆，每个分块主体累计最多 1000 万次自动 callout 工作计数。匹配中也检查取消；触及上限保留已经产生的行和诊断。模式最多 4096 字节。

当前 PCRE2 字节语义不等同完整 Python re 语义；禁用 UTF/UCP/JIT，拒绝 PCRE 专用控制动词，
并将 Python 严格结尾锚点 \Z 转为 PCRE2 \z。罕见语法和更多内核仍待验证。固定参考声明了
maxsize 参数但输出仍固定为 128 字节；Zero 实际应用参数。这一已知差异单独记录，不计作
全量对齐通过。构建通过 `make` 静态链接随依赖提供的 PCRE2；手动 Cargo 构建若需要相同
链接方式，设置 `PCRE2_SYS_STATIC=1`。许可说明随本地打包产物放在 docs/licenses。


保存的内核栈值与符号查询：

```sh
zero --offline analyze --image images/linux-sample-1.bin --symbols /path/to/exact.json.xz \
  --plugin linux.pscallstack --pids 2,3874 --unresolved --output callstack.json
```

别名为 `linux.pscallstack`、`linux.callstack`。`--pid` / `--pids` 对主任务 PID 先筛选，再枚举其线程，二者取并集。
输出 TID 是线程标识；TUI 提供 PID 列表及 unresolved 开关，MCP 使用相同参数。
参数参与缓存身份，不会把隐藏未解析值的结果复用于包含未解析值的请求。

在启用了 ORC 展开表的现代 Linux x86_64 内核（内核导出 `__start_orc_unwind` / `__start_orc_unwind_ip` 且 ISF 包含 `orc_entry` 与 `inactive_task_frame` 布局，兼容 Linux 4.14–6.3 ORC v1 与 6.4+ ORC v2）上，该插件优先使用有界 ORC 展开器从 `inactive_task_frame` 精确展开无 Frame Pointer 的内核调用栈，并在 `kernel_identity.pscallstack.unwind_method` 与各任务报告中显式标注 `orc`。当内核缺少 ORC 表/符号、为 ARM64 架构或单个任务在首帧无法通过 ORC 展开时，自动回退至固定 Volatility 参考算法（逐字栈扫描）并显式记录展开方式与回退诊断（单任务回退标记为部分结果，避免将启发式扫描伪装为完整展开）。

回退栈扫描按固定 Volatility 参考算法，从保存的 SP 起，以 8 字节步长扫描至 stack + 16 KiB。
原始零值不输出，Position 仍包含零值所在位置；最后一个未对齐栈字可跨过窗口末端，
但必须完整可读。栈扫描模式报告候选栈值，不是帧指针、ORC 或 DWARF 展开，
不能将每一行当成已确认的调用/返回关系。16 KiB 是参考窗口假设，未从内核配置证明实际
THREAD_SIZE；结果完整性只针对捕获的固定窗口。当前仅支持 64 位小端内核（支持 x86_64 4 级与 LA57 5 级页表）。

使用运行时 core / module / BPF / ftrace 符号，按该顺序查询；相同起点的 core 别名使用首项，
重叠 ELF 符号保留原表顺序。核心查询限定于 text/inittext；模块查询遵循固定参考的
全局门槛、ELF 边界和首模块归属，不能用模块雕刻或导出的范围替代。
索引使用有界区间扫描构建，后续查询不对重叠符号做无界回扫。没有符号的值默认省略，
`--unresolved` 保留并将 Name/Type/Module 显示为 N/A；零值仍省略。

x86 Value 按参考保留低 48 位并为原生地址显示补齐符号位，未保留被屏蔽的原始高位；
Address 显示完整虚拟地址。ARM64 保存的 SP 可从 thread.cpu_context.sp 读取，不做 PAC 剥离。
用户任务读取自己的任务地址空间；首个不可读栈字即停止，保留前缀和其他任务，
不会改用内核页表补出行。整数 SP 按原值验证范围，不通过清除异常高位修复。

每次最多尝试读取 64 MiB 栈字、输出 100 万行或 128 MiB 文本，覆盖记录最多 65536 个任务。
无效 SP、缺页、符号源受损及资源上限均保留诊断，不能据此证明缺失调用。覆盖与来源记录
位于 `kernel_identity.pscallstack`。native78 的完整默认、未解析值及 PID／线程组
用例已逐字段一致；这仍不代表完整架构和故障合同完成，见
[Volatility 对齐进度](volatility-parity.md)。


### Framebuffer 列举与导出

`linux.fbdev`（别名 `linux.fbdev`）默认只列举 fbdev 注册设备，Filename 为
Disabled。大小使用虚拟高度 × line_length，保留虚拟分辨率和 RUNNING/SUSPENDED 状态。
缺少注册符号、损坏槽位、不可读对象或设备名会报告诊断；注册数量确为零才是完整空表。
当前枚举与固定参考一致，检查前 num_registered_fb 个槽位，上限 32。

```sh
zero --offline analyze --image images/kali.raw --symbols symbols/kali-6.8.11-arm64.json.xz \
  --plugin linux.fbdev --output exports/fbdev.json
zero --offline dump --image images/kali.raw --symbols symbols/kali-6.8.11-arm64.json.xz \
  --mode framebuffer --dump-dir exports/framebuffers --output exports/fbdev-dump.json
```

也可在 analyze 中加 `--dump-dir` 启用导出。Start 可选择一个已注册的 fb_info 地址（见结果
元数据），留空导出全部注册设备；不接受 PID 或 End。MCP 使用 `zero_dump(mode="framebuffer")`，
TUI 在 fbdev 结果按 D 或在 Dump 窗口按 Alt+5，填写输出目录。结果导出元数据记录文件 SHA256、
大小、来源读取量和颜色位域。导出绕过分析缓存，重复文件名报诊断，不覆盖既有证据文件。

grayscale 为 0/1 时，按小端 packed-pixel RGBA 位域生成 PNG；支持 8..64 位字节对齐像素，
msb_right 会翻转通道位序，无 alpha 时为不透明。按固定参考保留未缩放通道整数，超过 255
饱和，不将 RGB565 自动放大到完整 8 位亮度。这里不做调色板解释。grayscale >1 的 FOURCC
保留原始 RAW 字节。PNG 转换尊重行 stride，因此有行 padding 时可能与固定参考的连续
像素读取不同；不通过忽略 padding 来制造一致。单缓冲/文件上限 256 MiB，PNG 上限 16 Mi
像素，逐行处理并可取消；缺页不会补成黑色，未完成的文件不会发布。


### Windows VAD 字节正则扫描

`windows.vadregexscan`（别名 `windows.vadregexscan`）与 Linux VmaRegExScan
共用 PCRE2 字节扫描和显示处理，输出 PID、Process、Offset、Text、Hex 全部五字段。

```sh
zero --offline analyze --image images/feat-windows-plugins/WinDump/WinDump.mem \
  --plugin windows.vadregexscan --pids 844,7688 --pattern 'MZ' \
  --output exports/vadregex.json
```

`--pid` 与 `--pids` 在扫描前取并集，`--maxsize` 为 1..4096，默认 128；这些参数和模式均参与
Windows 缓存身份。TUI 参数面板与 MCP zero_analyze 使用相同参数，正则中的空格保留。
搜索默认 DOTALL，显示时另做无默认 DOTALL 的锚定重匹配；Text 为 UTF-8 替换解码，Hex
保留完整显示字节。固定参考声明 maxsize 却固定读取 128 字节，非默认参数差异单独报告。
PCRE2 与 Python re 的完整语法仍有边界，不能把个别用例一致当作全部语法兼容。

扫描只依赖带有效 VAD tag 的范围和进程内存映射，不要求同时读出文件名或保护字段；父指针
不一致会报告诊断，并继续验证子节点。遍历有地址、tag、循环、数量和深度校验；相邻范围
合并，不同物理页但虚拟连续可以跨页匹配。页面读取复用 Windows prototype、transition、
分页附件及压缩页恢复。仅对已读到零页表项的范围做稀疏跳转，避免大型保留 VAD 耗尽逐页
尝试预算；跳过的范围仍计入未读覆盖，既不补零搜索，也不证明没有内容。

资源上限与 Linux 正则扫描相同：每进程驻留读取 256 MiB、100 万次页面尝试，16 MiB
分块和 4 KiB 重叠，总输出 10 万行 / 128 MiB。命中上限、缺页或损坏对象保留已验证前缀
并标记部分，覆盖元数据位于 kernel_identity.vad_regex_scan，部分结果不进入成功缓存。

Windows 正则结果还在 recovered_start_page_hits 中记录命中起始页的恢复来源；这不是整个
跨页匹配的逐字节来源清单。参考扫描层未读取 prototype 页时，Zero 可以多出恢复命中，
默认逐字段差分保留为未通过，不据此宣称隐藏内存或恶意行为。


### Windows VAD 链接遍历

`windows.vadwalk`（别名 `windows.vadwalk`）输出 PID、Process、Offset、Parent、Left、
Right、Start、End、Tag 全部九字段。End 是包含的最后一个字节；内部共享范围仍使用不包含
末端的形式，避免与扫描/导出范围混淆。父指针平衡位按布局清除，x86 直接 Parent 保留原值。

```sh
zero --offline analyze --image images/feat-windows-plugins/WinDump/WinDump.mem \
  --plugin windows.vadwalk --pids 468,7688 --output exports/vadwalk.json
```

不指定 PID 时遍历全部活动进程的 VAD；`--pid` 与 `--pids` 取并集。MCP zero_analyze 与 TUI
参数面板使用同一入口；此插件不接受搜索模式。遍历验证地址、pool tag、范围、循环、深度
和数量；父链不一致会报告诊断，并继续验证可读子节点。不可读的链接显示 N/A，不伪装为零。
无有效 tag 的根只访问子节点，其他无有效 tag 的节点不作为 VAD 输出。

每进程最多 100 万节点、深度 100；全结果最多 100 万行 / 128 MiB 文本、65536 项进程覆盖
报告。触及上限、未读字段或损坏链路保留已读取前缀并标记部分。覆盖、PID 选择与 End 语义
记录在 kernel_identity.vad_walk；与扫描器共享带 tag 的遍历，不要求同时读出文件名或保护
字段。真实全字段验证范围见 [Volatility 对齐进度](volatility-parity.md)。

`windows.pe_symbols` 按模块文件名查询精确符号，CLI 使用
`--source kernel|processes --module 文件名`，并重复传入 `--symbol-name 名称`
或 `--address 绝对地址`。同时指定时名称优先；名称区分大小写，重复查询保留重复记录，
地址只作精确匹配。输出三列为 Module、Symbol、Address。进程模块来自文件映射 VAD，
查询实例按进程链表及 VAD 的 root/left/right 顺序选择。TUI 的参数窗口也提供这四项输入。

先对所有实例尝试精确 RSDS/PDB，再用可读 PE 导出项补查。WOW64 模块按自身 PE
机器类型校验符号；外部模块不能借用内核符号。转发导出保留导出表中的 RVA，
不假设转发目标已经解析。缺页保留已读记录并标记部分结果；无法读取的导出项不补零。
本插件暂不复用成功结果缓存，以免外部 PDB 改变后返回过期结果。

查询来源记录模块基址、页表和 PE 头是否需要恢复。Zero 的 prototype 页面恢复可能使
其较早选中一个 Volatility v2.28.2 无法读取的实例，尤其是同名 WOW64/原生 DLL
同时存在时；此时名称查询地址可能不同，不能将该用例算作差分通过。PE 机器类型、
section 表和范围均需验证；外部 PDB 的在线获取、同地址别名次序及更多损坏输入仍需验收。


`windows.suspended_threads` 枚举活动进程的线程链，保留
SuspendCount 非零且状态不是 Terminated 的线程。输出 Process、PID、TID、StartFile、
StartSymbol、StartAddress、Win32StartFile、Win32StartSymbol、Win32StartAddress 九列。
路径按归属进程的文件映射 VAD 半开范围查找，符号按模块精确地址查询，不猜测最近符号。
无文件映射 VAD 的进程不输出；两个路径任一个以 `\WorkFoldersShell.dll` 结尾则排除。
这些筛选沿用固定参考插件，输出条目只是调查线索。

```sh
zero --offline analyze --image /path/to/memory.raw --symbols /path/to/exact.json \
  --plugin windows.suspended_threads --output suspended.json
```

缺少挂起计数、归属、线程字段或 VAD/符号页时保留诊断与已读取记录。
线程遍历上限一百万，归属 VAD 缓存和输出文本各限 128 MiB，超限标记 partial。
外部 PDB 依赖暂未纳入缓存键，因此该插件与 PESymbols 均禁用结果缓存。
目前正向输出和精确导出符号由合成测试验证；五份公开镜像的最终输出均为空，
不证明真实挂起线程恢复。ARM64、真实挂起线程/PDB 归属及损坏内存等价性仍待验收。


`windows.debugregisters` 读取活动进程线程的 `Tcb.TrapFrame`，按精确
ISF 布局解码 Dr7 和 Dr0–Dr3。跳过 Dr7 为零、状态 Terminated（4）、四个调试地址全零
的线程；归属进程无文件映射 VAD，或四个地址均不在文件 VAD 中，也不输出。
输出 Process、PID、TID、State、Dr7，以及每个 Dr0–Dr3 对应的 Range 和 Symbol，共 17 列。
PID 来自归属 EPROCESS，TID 来自线程 Cid；旧布局优先使用 ThreadsProcess 归属字段。
Dr7 按参考插件输出十进制整数；Dr0–Dr3 为十六进制地址。

```sh
zero --offline analyze --image /path/to/memory.raw --symbols /path/to/exact.json \
  --plugin windows.debugregisters --output debug-registers.json
```

Range 列是匹配的文件路径；地址按 VAD 半开区间匹配，Symbol 只接受精确地址的
PDB/PE 命名导出。不根据最近导出名推断符号。未映射地址仍显示原始寄存器值，路径和
符号为空；字段、页面或符号源缺失保留 partial 诊断。调试寄存器存在本身不证明恶意。
遍历数量、VAD 缓存、输出文本及共享符号缓存均有上限，超限保留已读取记录。
该插件暂不缓存结果，ARM64 明确未支持。真实验收范围与差异见 Volatility 对齐进度。

`windows.poolscanner` 扫描参考实现内置的 15 个内核池约束，输出
`Tag`、`Offset`、`Layer`、`Name`。Windows 10 以前扫描物理内存，之后扫描 primary
虚拟层的实际映射，包含用户半区及递归页表 alias。进程、线程和文件按参考做结构与类型校验；
非 executive 的 hive 等保留原始观察，不额外要求 hive 签名，也不保证每条记录都是活动对象。
文件名缺页跳过该文件后继续；其他缺页诊断仍可能使结果标记为 partial。
目前只支持参考要求的 Intel32/Intel64。native75 的 Win10、Win11、Win7、Server 2008、
Server 2003 五套默认样本已逐字段及重复数一致；跨构建、参数和完整故障合同仍需验收。

`windows.windowstations` 扫描 x64 的 `Wind` 窗口站池。它按内核版本选择参考 GUI 符号表，在对应会话的进程地址空间中读取名称和链表。输出 Offset、Name、SessionId。名称需通过参考 UNICODE 长度检查，按 UTF-16 及 NUL 截断；参考接受的控制字符和异常名称作为原始观察保留。x86 与未映射的构建版本明确不支持。native73 的 Win10 15063 为 15/15 条、三列一致，包含保留池内存中的异常名称；Win7 7601 为双侧空结果。这还不是完整 GUI 插件验收。

`windows.desktops` 从这些窗口站的 `rpdeskList` 读取桌面，再按 `PtiLink` 列出线程所属进程。输出 Offset、Window Station、Session、Desktop、Process、PID。x86 与未映射构建明确不支持。Win10 15063 的 28 行已与参考全字段一致；Win7 7601 为双侧空结果。这还不是完整 GUI 插件验收。

`windows.deskscan` 直接扫描 `Desk` 池。它要求桌面和父窗口站都有名称，再列出线程所属进程，列与 Desktops 相同。Win10 15063 的 28 行包含链表未覆盖的 `Winlogon` 桌面；Win7 7601 为双侧空结果。

```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.deskscan --output deskscan.json
```


```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.desktops --output desktops.json
```


```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.windowstations --output windowstations.json
```

```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.poolscanner --output poolscanner.json
```


`windows.windows` 枚举每个桌面的窗口。输出 Offset、Station、Session、Desktop、Window、Procedure、Process、PID。窗口地址是参考实现报告的指针字段地址。过程地址为零时保留 `0x0`，名称缺失时留空。x86 与未映射构建明确不支持。native71 的 Win10 15063 为 3063/3063 行全字段一致；其中四行的无效 UTF-8 进程名按参考截断为空，完整 PID 原值保留。过程地址不可读时保留 `N/A` 并标记部分结果；已读出 1..0x1000 的无效过程地址仍跳过。该故障行为已有合成验证，更多真实故障样本仍待验收。Win7 7601 为双侧空结果。这还不是完整 GUI 插件验收。

```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.windows --output windows.json
```

`windows.netstat` 从 `tcpip.sys` 的分区表和端口池读取活动端点，不扫描池标签。输出 Offset、Proto、LocalAddr、LocalPort、ForeignAddr、ForeignPort、State、PID、Owner、Created。需要该驱动的精确 PDB。监听套接字的远端地址为 `0.0.0.0` 或 `::`，UDP 为 `*`。Win10 15063 的 92 条、Win7 7601 的 121 条已与参考全字段一致。没有端口池字段的旧布局会明确失败。

```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.netstat --output netstat.json
```

`windows.shimcachemem` 读取内存中的 Shimcache LRU 链表，而不是注册表 AppCompatCache。Windows 8.1 及以后从 `ahcache.sys` 的 `.data` 找两个句柄并使用第二个；更早的 x64 在 NT 内核模块里找内联句柄。输出 Order、Last Modified、Last Update、Exec Flag、File Size、File Path。没有该字段时输出 `N/A`。Win10 15063 的 13 条、Win7 7601 的 220 条已与参考全字段一致。

```bash
zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
  --plugin windows.shimcachemem --output shimcache.json
```


规范入口 windows.registry.scheduled_tasks.full 输出 Task Name、Principal ID、
Display Name、Enabled、Creation Time、Last Run Time、Last Successful Run Time、
Trigger Type、Trigger Description、Action Type、Action、Action Arguments、Action Context、
Working Directory、Key Name。任务名来自 TaskCache Tree 的 GUID 对应关系，每个动作与每个
触发器组合成一行。支持执行命令、COM、消息框与注册表中的时间、事件、登录、会话、
WNF、启动触发器；缺失字段为 N/A。短名称入口保留原有七列视图。

    zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
      --plugin windows.registry.scheduled_tasks.full --output tasks.json

固定参考 v2.28.2 会交换 DynamicInfo 的创建／上次运行字段，省略 COM GUID 数值段的
前导零，Time 描述为空，Email 动作对象为空；标准入口保留这些参考行为。
Win10 15063 的 232 行、Win7 7601 的 92 行完成全字段对照，但镜像的 hive／进程链损坏
诊断仍会令结果为 partial。更多版本、x86 和完整故障行为仍待验收。


windows.unhooked_system_calls 查询 ntdll.dll 的 45 个固定函数，
比较各进程相同虚拟地址的前 32 字节。输出 Function、Distinct Implementations、
Total Implementations；后一列是参考选定的多数实现进程数。相同字节属于同一个分组，
空差异字符串表示只有一组可读实现，不代表缺页进程没有异常。

    zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
      --plugin windows.unhooked_system_calls --output unhooked.json

符号定位使用精确 PDB 优先、PE 导出回退，按固定参考只从直接映射的捕获页读取 PE 头、
导出数据和函数字节，允许 transition PTE，不重建 prototype 或 pagefile 内容。
其他 PE 查询的页面恢复行为不变。外部模块 PDB 会影响结果，因此该插件每次重算。
固定参考只比较发现的前两组实现，平票时第二组为多数；这不是完整的恶意软件判定。
Win10 15063、Win7 7601 各 45 行已完成全字段对照，仍保留损坏链表／VAD 的 partial 诊断。


windows.strings 读取外部字符串文件，每行使用十进制偏移和字符串正文
（例如 strings -td 的输出）。输出 String、Physical Address、Result，原始输入次序和
重复行都会保留。String 按参考的 Latin-1 字节解码，包含行末换行；终端会转义控制字符。

    zero analyze --offline --image memory.raw --symbols ntkrnlmp.json \
      --plugin windows.strings --strings-file strings.txt --pids 4,2440 --output strings.json

MCP 的 zero_analyze 使用 strings_file 和 pids 字段；终端参数框提供“字符串文件”和
PID 列表。文件变化后重新运行会重新读取并计算 SHA256，不复用旧分析结果缓存。
文件目前必须是本地普通文件，最大 64 MiB，每行最大 1 MiB，最多一百万条记录。

固定参考 v2.28.2 的内核反查键为底层偏移页号，进程反查键却为虚拟页号，连续映射的
所有页保留整段起点，且不区分底层映射来源。这些输出规则按固定版本保留。PID 筛选只
筛选进程归属，内核归属始终参与；找不到对应 PID 时不会报“PID 不存在”。
Result 的归属集合稳定排序；FREE MEMORY 只表示当前映射中未找到归属，不等于已证明
该页从未使用。页表／进程链损坏仍保留 partial 诊断。

### 直接／间接系统调用检测

`windows.direct_system_calls` 和
`windows.indirect_system_calls` 扫描活动用户进程的不足
10,000,000 字节 VAD。输入示例：

```sh
zero --offline analyze --image memory.raw --symbols symbols/kernel.json \
  --plugin windows.direct_system_calls --output direct.json
zero --offline analyze --image memory.raw --symbols symbols/kernel.json \
  --plugin windows.indirect_system_calls --output indirect.json
```

五列为 Process、PID、Range、Address、Disasm；匿名区域的 Range 为 N/A。
检测会验证寄存器写入和终止指令，并排除 ntdll.dll、win32u.dll 内的候选；间接调用还
验证跳转目标的 syscall 指令及 DLL 路径。候选命中可输出同一指令块多次，保持参考
记录数。两项按固定参考扫描所有活动进程，不接受 PID 筛选；参考继承的通用 Yara 参数
并未用于实际规则，本入口不提供这些无效参数。

反汇编使用静态链接的 [Capstone 5.0.6](https://www.capstone-engine.org/)（仅编译 x86
后端），无需安装 Python、Capstone 动态库或 Yara。缺页、VAD 损坏和扫描资源上限保留
部分结果与覆盖诊断；未命中不代表内存完整或没有恶意代码。

### Skeleton Key 检测

`windows.skeleton_key_check` 在第一个可用的 `lsass.exe`
地址空间中寻找 `cryptdll.dll`，依次尝试精确 PDB、`CDLocateCSystem` 导出函数分析、
RC4-HMAC 结构签名扫描。仅支持 x64，按参考自行选择进程，不接受 PID 筛选。

```sh
zero --offline analyze --image memory.raw --symbols symbols/kernel.json \
  --plugin windows.skeleton_key_check --output skeleton.json
```

输出 PID、Process、Skeleton Key Found、rc4HmacInitialize、rc4HmacDecrypt。
可用 PDB 时比较精确函数地址，否则检查指针是否位于 cryptdll 映射内。
扫描路径另外验证 Encrypt、Finish 指针；数组路径只按 EncryptionType 筛选，保持固定
参考的区别。PDB/导出路径成功构造数组后，缺页会保留诊断，不将失败数组替换成扫描
结果。PDB 可离线复用，在线模式可下载身份匹配的微软符号。未找到 lsass、cryptdll
或存在不可读记录时会保留部分结果说明。

### TrueCrypt 缓存口令

`windows.truecrypt.passphrase` 选择模块链中第一个名为 `truecrypt.sys` 的驱动，扫描其
首个 `.data` section。支持 x86/x64；`--min-length` / MCP `min_length` 默认 5，最大
候选长度为 64，终端参数按插件保存。示例：

```sh
zero --offline analyze --image memory.raw --symbols symbols/kernel.json \
  --plugin windows.truecrypt.passphrase --min-length 5 --output truecrypt.json
```

输出 Offset（口令字节首地址）、Length、Password。长度字段按 `.data` 起点每 4 字节
检查一次，只接受 `[0x20, 0x7f)` 的 ASCII 字节和口令后间隔一字节的三个零填充字节。
为保持固定参考行为，不检查中间那个应为 NUL 的字节，候选也可跨出 section 末端到
仍可读取的映射中。`min-length 0` 可产生空字符串，超过 64 会得到空候选；允许有符号
下限，但遇到被该下限选中的负长度记录时与参考一样报错。

缺页保持部分结果和计数，不补零；扫描最多 64 MiB、输出最多 100,000 行，达到上限
会保留明确诊断。缺失 TrueCrypt 驱动时输出为空；空结果不证明内存中不存在其他
形式的加密材料。真实正向缓存口令镜像仍待验收。

`windows.driverirp` 输出驱动的 28 个标准 IRP 入口，列为 Offset、Driver Name、
IRP、Address、Module、Symbol。默认符号归属遵循固定参考的 SSDT 模块集合：每个已
加载模块都按自己的基址查询同一份内核 ISF 的精确 RVA，保留全部同址别名和 inclusive
模块末端。这里的外部模块符号名是该参考查询产生的归属，不保证来自该驱动自己的
PDB。默认路径不请求外部 PDB；需要独立模块精确符号时使用 `windows.pe_symbols`。
驱动名称／处理函数单页不可读时仍可能输出部分结果并保留诊断。

DriverIrp 对 MajorFunction 指针先按地址层掩码截断，再与镜像内的
`MmSystemRangeStart` 比较，边界相等时保留。该标量缺页时使用参考默认门槛；
处理函数数组的单项读取失败会记录诊断并继续后续项。

DriverIrp 名称按直接 `NameInfo.Name.String` 读取，优先旧式 NameInfoOffset，
否则从名称偏移表查询；按 Length 解码 UTF-16，不额外要求 MaximumLength
或偶数长度。没有名称偏移显示 N/A；成功读取零长度名称保留空字符串。非零名称 Buffer 缺页会保留诊断及其他
可读处理函数。

DriverIrp／DriverModule 的驱动候选与参考共享池约束恢复；DriverStart 必须
有八个可读字节，即使是 x86 指针。值为零或严格大于内核门槛才保留。
不可读的雕刻候选会被拒绝并计入覆盖元数据；名称和处理函数的缺页诊断
仍独立保留。

### 深度取证增强选项与扩展列

- `windows.handles`：Key 句柄沿 `_CM_KEY_BODY -> _CM_KEY_CONTROL_BLOCK -> ParentKcb` 还原完整注册表键路径（支持 UTF-16 与 Win10 14393+ `KEY_HIVE_ENTRY` 节点跳过）；File 句柄补全 `\Device\<DeviceName>` 前缀；Process / Thread 句柄输出 `{name} Pid {pid}` / `Tid {tid} Pid {tpid}`。
- `windows.dumpfiles`：支持 `SharedCacheMap`（`InitialVacbs` 及单级／多级递归 `Vacbs` 树，导出 `.vacb`）、`--physaddr` 直接提取物理偏移处的孤立 `_FILE_OBJECT`、`--address`/`--start` 虚拟地址提取，以及 `--name` / `--ignore-case` 名称筛选（`pid == 0` 时可跨全进程提取）。
- `windows.malfind`：排除正常非私有 `PAGE_EXECUTE_WRITECOPY` 映射与全零／全未映射空 VAD（跳过计数记入 `kernel_identity.malfind.skipped_empty_vads`），检测硬件脏页 RX 注入（`Dirty RX page @ 0x...`），为 WOW64 进程自动切换 32 位 Capstone 反汇编，并标注 `MZ header` 与函数序言。
- `windows.etwpatch` / `windows.processghosting` / `windows.suspicious_threads`：`etwpatch` 扩展至 `ntdll.dll` 与 `advapi32.dll` 共 9 个 ETW/Trace 函数（覆盖 WOW64 副本及 `int3`/NOP sled/常见补丁序列）；`processghosting` 新增 VAD 级 `_CONTROL_AREA.DeleteOnClose` 与 `_FILE_OBJECT.DeletePending` 检测；`suspicious_threads` 检测起始于次级 `.exe` VAD 的线程（`SecondaryExecutableMapping`）。
- `windows.pstree` / `windows.printkey` / `windows.consoles`：`pstree` 追加 `Audit`、`Cmd`、`Path` 三列（共 13 列），并在 `--pid`/`--pids` 筛选时保留完整祖先与子孙血缘；`printkey` 允许省略 `--hive` 自动遍历全部已验证 hive；`consoles` 追加 `ScreenText` 第 7 列还原屏幕缓冲文本，并尽力参考注册表 `Console` 键放宽历史缓冲扫描上界。
- `windows.netscan` / `windows.netstat`：支持 `--include-corrupt`（MCP `include_corrupt`）保留部分损坏的池／分区表端点并附加明确诊断（标记为 partial）。
- `windows.timeliner` / `linux.timeliner`：`windows.timeliner` 纳入 `psscan`、`thrdscan`、`dlllist`、`sessions`、`netstat`、`shimcachemem` 及 MFT `$FN` 时间戳；双平台均支持 `--plugin-filter`（MCP `plugin_filter`）按源插件筛选时间线。
- `linux.pagecache.files` / `linux.pagecache.recover_fs`：支持 `--tmpfs-only`（仅限 `tmpfs` 超级块）与 `--archive`（原子流式打包导出 `recovered_fs.tar.gz` / `recovered_tmpfs.tar.gz`，并在 `kernel_identity.recovered_archive` 记录 SHA256 与文件数）。
- `linux.check_syscall`：64 位 x86 内核同时检查 `ia32_sys_call_table`，并在 ISF 缺失数组长度时提供相邻符号间距与有界 Capstone 反汇编回退（附明确 partial 诊断）。
- 多 PID 批量筛选：`--pids`（与 `--pid` 取并集）现已覆盖 23 个 Windows 进程插件（含 `windows.findevil`）及 `linux.containers`、`linux.process_spoofing`、`linux.vmayarascan`。

### Windows 精确调用栈展开（`windows.callstack`）

`windows.callstack`（别名 `windows.callstack.CallStack`）采用纯 Rust 跨架构调用栈展开引擎，支持 Windows 完整／位图崩溃转储（`PAGE/DUMP`、`PAGE/DU64`、`SDMP`/`FDMP`）、内核 triage 转储、用户态 `MDMP` minidump 以及常规 RAW／休眠镜像的活动线程调用栈还原。

```sh
# 崩溃转储／triage／minidump 故障调用栈
zero --offline analyze --image crash.dmp --symbols symbols/kernel.json \
  --plugin windows.callstack --output exports/callstack.json
# 用户态 minidump（无需内核符号）或按线程 ID 筛选
zero --offline analyze --image app.dmp --plugin windows.callstack --tid 3060 \
  --output exports/minidump-callstack.json
# 常规镜像指定 PID／线程的活动调用栈
zero --offline analyze --image memory.raw --symbols symbols/kernel.json \
  --plugin windows.callstack --pids 4,1234 --tid 1238 --output exports/thread-stack.json
```

输出十列：`PID`、`Process`、`TID`、`Frame`、`IP`、`SP`、`Module`、`Symbol`、`Trust`、`Details`。

- **展开层次与置信度（`Trust`）**：
  - `context`：第 0 帧直接来自转储头部 `ContextRecord`、triage/minidump `CONTEXT`、KPRCB `ProcessorState.ContextFrame`、`_KTRAP_FRAME` 或 `_KSWITCH_FRAME`。
  - `unwind_info`：按 PE 异常目录 `.pdata` 精确展开——x64 支持 `RUNTIME_FUNCTION` 二分查找与 `UNWIND_INFO`/`UNWIND_CODE`（`UWOP_PUSH_NONVOL`、`UWOP_ALLOC_LARGE`、`UWOP_ALLOC_SMALL`、`UWOP_SET_FPREG`、`UWOP_SAVE_NONVOL`、`UWOP_SAVE_NONVOL_FAR`、`UWOP_SAVE_XMM128` 跳过、`UWOP_PUSH_MACHFRAME` 与 `UNW_FLAG_CHAININFO` 链式展开）；ARM64 支持打包与扩展 `.xdata` 展开码。
  - `frame_pointer`：x86 EBP、x64 RBP 或 ARM64 X29/FP 帧指针链展开。
  - `stack_scan`：缺少或损坏 `.pdata` 且帧链不可用时的有界启发式栈扫描兜底（单步扫描上限 256 个栈字，命中已加载模块后即恢复精确展开，并显式标为部分结果）。
- **符号与参数**：符号按精确内核 ISF／模块 RSDS PDB（优先）或 PE 导出表（回退）格式化为 `module!symbol+offset`，缺少符号名时显示 `module+rva`。CLI 支持 `--pid`、`--pids` 与 `--tid`；MCP `zero_analyze` 对应 `pid`、`pids`、`tid`；TUI 参数弹窗（`P`）同步提供 PID 列表与 TID 筛选。`windows.crashinfo` 在 `kernel_identity.callstack` 中附带离线故障栈预览与 `windows.callstack` 联动提示。
- **边界与诊断**：单线程最多展开 128 帧；遇到缺页、损坏 `.pdata`、栈指针循环／倒退或达到帧数上限时保留已展开前缀并标记 `complete: false` 与显式诊断，绝不伪造帧。因可能读取外部模块 PDB，本插件不复用成功结果缓存。

### 深度恶意内存检测与降噪关联（FindEvil / PE-sieve / Moneta 风格）

`windows.findevil`（别名 `windows.pe_sieve`）融合 PE-sieve 风格的内存映像结构比对与 Moneta 风格的良性模式降噪分级，对用户态进程与模块进行多维结构异常线索检测，支持 `--pid` 与 `--pids` 过滤：

```sh
zero --offline analyze --image memory.raw --symbols symbols/ntkrnlmp.json \
  --plugin windows.findevil --output findevil.json
zero --offline analyze --image memory.raw --symbols symbols/ntkrnlmp.json \
  --plugin windows.findevil --pids 1040,2440 --output findevil-target.json
```

输出 11 列：`PID`、`Process`、`Anomaly`、`Priority`、`Address`、`Size`、`Protection`、`Module`、`Evidence`、`NoiseReason`、`Coverage`。结构化异常类别涵盖：

- `HOLLOWED`：主映像 `PEB.ImageBaseAddress` 与 `EPROCESS.SectionBaseAddress` 失配，或主映像位于私有无文件映射 VAD；
- `PE_HDR_MOD`：PE 头抹除/篡改（如清零 MZ 头、入口点落出所有节或指向非可执行节、节表出现 `RWX` 可写可执行节）；
- `MOD_STOMPING`：文件映射模块出现 `RWX`/`WRITE` 执行权限改写、或内存 PE `SizeOfImage` 与 PEB LDR 记录失配；
- `PEB_UNLINKED`：VAD 存在文件映射模块但 PEB 三链表（`InLoad`/`InMem`/`InInit`）完整遍历后仍缺失（仅在对应 PEB 链表完整时输出，缺页不误报）；
- `IMPLANTED_PE` / `SHELLCODE` / `PRIVATE_EXEC` / `UNBACKED_CODE`：私有可执行区域内嵌 PE 映像、典型 shellcode 字节序特征、无文件映射私有可执行页或执行态无文件支撑代码；
- `IAT_HOOK` / `INLINE_HOOK` / `ETW_PATCH`：已解析 IAT 指向非所属模块或私有内存（自动过滤已知 `kernel32 -> kernelbase` / `api-ms-win-*` 系统转发并计入统计）、关键导出函数入口跳转/补丁（区分模块内 trampoline 与跨模块/私密内存跳转；识别 `EtwEventWrite`/`AmsiScanBuffer` 等安全函数 `ret`/`xor eax,eax; ret` 补丁）；
- `SUSPICIOUS_THREAD`：活动线程入口落在私有可执行或无文件支撑 VAD 中。

每条记录携带结构化优先级（`high` / `medium` / `low` / `info`）与 `NoiseReason`：识别到 CLR/.NET JIT、浏览器/脚本引擎 JIT、CFG/全零保留页、常规 `.mui`/`.nls` 资源映射、系统转发/Shim 验证器或模块内 trampoline 时会显式降级并标注原因，同时完整保留证据行供人工复核（从不静默丢弃；对 `IMPLANTED_PE`、`ETW_PATCH`、`HOLLOWED` 等高危结构线索不做 JIT 降级）。所有输出均为**待复核线索**而非自动化恶意判定；遇到缺页、无法翻译的头部/VAD 或上限截断时会标记 `complete=false` 并记录 `kernel_identity.findevil` 覆盖边界，绝不以残缺视图证明无异常。

跨插件关联命令 `zero triage`（一键应急初筛）与 `zero dossier --pid <PID>`（进程全景档案）同步集成了 MemProcFS FindEvil 风格的跨插件多维风险聚合与 Moneta 降噪：

```sh
zero --offline triage --image memory.raw --symbols symbols/ntkrnlmp.json \
  --playbook windows-quick --output triage.json
zero --offline dossier --image memory.raw --symbols symbols/ntkrnlmp.json \
  --pid 2440 --output dossier-2440.json
```

- 按进程实体与模块实体（`module_entities`）双维度汇总来自 `windows.findevil`、`windows.malfind`、`windows.hollowprocesses`、`windows.suspicious_threads`、`windows.pebmasquerade`、`windows.processghosting`、`windows.etwpatch`、`windows.ldrmodules`、`windows.psxview`、`windows.orphan_kernel_threads`、`windows.netscan` 等多插件信号；
- 区分风险维度（`hollowing`、`injection`、`hooking`、`tampering`、`masquerade`、`thread`、`hidden_process`、`ghosting`、`network`、`kernel`、`coverage`），跨维度与跨插件相互印证加权排序，对单插件同类噪声做边际递减；
- 保留每条线索的来源插件、地址锚点、模块路径、`priority`、`noise_reason` 与 `source_complete` 覆盖状态，且区分 `InInitOrder` 正常缺失主程序、已退出进程残留及常规环回网络端点。

### Linux 云原生容器上下文与隔离异常线索（`linux.containers`）

`linux.containers`（别名 `containers`）通过精确 ISF 读取进程 `task_struct.nsproxy` 的六个命名空间 inode（`mnt_ns`、`pid_ns_for_children`/`pid_ns`、`net_ns`、`uts_ns`、`ipc_ns`、`cgroup_ns`）、`task_struct.cgroups`（cgroup v1/v2 `kernfs_node` 与旧版 `dentry` 路径）、OverlayFS 挂载（`merged`/`upperdir`/`workdir`/`lowerdir`）及能力集合，识别 Docker、containerd、CRI-O、Podman、LXC 与 Kubernetes Pod UID / Container ID。支持 `--pid` / `--pids`（二者取并集）筛选目标进程。

```sh
zero --offline analyze --image memory.raw --symbols /path/to/exact.json.xz \
  --plugin linux.containers --output containers.json
```

输出 12 列：`PID`、`PPID`、`Name`、`Runtime`、`ContainerID`、`PodUID`、`CgroupVersion`、`CgroupPath`、`Namespaces`（与宿主机基线不同的命名空间后标 `*`）、`OverlayFS`、`HighRiskCaps`、`AnomalyClues`。按容器维度聚合的摘要（成员 PID、进程名、主机名、K8s 环境变量线索、OverlayFS 路径与异常线索汇总）保存在 `kernel_identity.containers.by_container`。

交叉检测以下待复核结构线索（均以 `待复核线索:` 标注，不构成恶意或逃逸定论）：

- `SHARED_HOST_PID_NS` / `SHARED_HOST_NET_NS` / `SHARED_HOST_MNT_NS` / `SHARED_HOST_IPC_NS`：位于容器 cgroup 内但与宿主机基线共享对应命名空间；
- `NON_ROOT_NS_HIGH_RISK_CAPS(...)` 与 `PRIVILEGED_CONTAINER_CAPS`：非初始命名空间或容器进程持有高危能力位（如 `sys_admin`、`sys_module`、`sys_rawio`、`sys_ptrace`、`dac_read_search`、`bpf`、`perfmon`、`net_admin`、`checkpoint_restore`）；
- `HOST_ROOT_MOUNT_VISIBLE(...)` / `SENSITIVE_HOST_MOUNT(...)`：非初始挂载命名空间内可见可写宿主机根挂载或运行时套接字（如 `docker.sock`、`containerd.sock`、`crio.sock`、`/host`），并避免对正常单文件绑定（如 `/etc/hosts`）误报。

缺页、缺失 `cgroup_ns`/`cgroups`/`ovl_fs` 字段或无法建立宿主机基线时均保留明确 partial 诊断，不完整视图不能证明无异常。

### Windows 离线 LSASS 凭据与密钥结构取证（`windows.lsass`）

`windows.lsass`（别名 `windows.lsass.Lsass`）定位活动 `lsass.exe` 进程及其核心安全模块（`lsasrv.dll`、`wdigest.dll`、`kerberos.dll`、`tspkg.dll`、`dpapisrv.dll`），检查 `_EPROCESS.Protection`（PPL 保护级别与签名者）、Credential Guard（`LsaIso.exe` 与 MSV `isIso` 隔离标记）以及模块换页驻留状态。

结构偏移严格来自声明式版本/架构布局表（`src/windows/lsass_layouts.json`，覆盖 NT6+ Vista/2008 至 Windows 11/Server 2025 x86/x64），按精确 OS build、架构与模块 PE/PDB 身份校验；未知构建或未声明架构（如 Server 2003、ARM64）明确报不支持，绝不猜测偏移。模块全局符号（`LogonSessionList`、`LogonSessionListCount`、`InitializationVector`、`h3DesKey`、`hAesKey`、`l_LogSessList`、`KerbGlobalLogonSessionTable`、`TSGlobalCredTable`、`g_MasterKeyCacheList`，支持裸名与微软公共 PDB 的 C++ 修饰名）通过精确模块 PDB/ISF 解析，复用内置 AES-CFB128 与 3DES-CBC 引擎解密 LSA 保护内存块。

```sh
# 默认脱敏/摘要取证视图（不暴露原始哈希、口令与 MasterKey）
zero --offline analyze --image memory.raw --symbols /path/to/ntkrnlmp.json \
  --plugin windows.lsass --output lsass-summary.json

# 显式输出完整解密凭据（CLI: --reveal-secrets；MCP: reveal_secrets: true；TUI 参数框）
zero --offline analyze --image memory.raw --symbols /path/to/ntkrnlmp.json \
  --plugin windows.lsass --reveal-secrets --output lsass-full.json
```

输出 12 列：`PID`、`LogonID`、`Session`、`User`、`Domain`、`LogonType`、`Package`（`MSV` / `WDigest` / `Kerberos` / `TSPkg` / `DPAPI`）、`CredKind`、`Credential`、`Protection`、`KeyStatus`、`LogonTime`。模块清单、保护状态与换页统计记录在 `kernel_identity.lsass`。该插件不将结果写入磁盘分析缓存，缺页或缺少精确模块符号时保留已恢复会话与明确 partial 诊断；当前所有构建配置为合成验证（`synthetic`），真实镜像结果请结合诊断核查。


# 供热量测驱动换版台

本地换版台先核对计量构件的 ELF GNU 符号版本，再实际运行同一批合成工况。操作员可据此分别判断旧站能否继续采集、新旧接口能否共存，以及错值来自接口没有兑现还是同版本读数发生偏差。数据使用人工整数。

## 环境与入口

冻结环境使用 Linux x86-64、Node.js 24.22.2、npm 11.19.1、Clang 14.0.6、GNU ld 2.40、glibc 2.36。Node.js 为工具主体。仓库内 C 源是良性原生夹具和动态调用探针，由构建命令在本地生成，不使用第三方 npm 包。

`npm run build`
npm test
npm run acceptance
npm run witness
```

`HEAT_BUILD` 可指定探针和合成库的输出目录，默认在系统临时目录使用按当前用户和仓库区分的目录，以便在只读或禁止执行的工作区构建。执行只选择由本项目构建的 `candidate`、`legacy` 和 `drift`。每次开启本地子进程，固定输出大小及等待预算。提高验收深度可在保持固定候选目录的前提下增加合成工况。正式台架使用同一冻结工具链，默认探针等待上限 900 毫秒。

`npm run witness` 会先构建，再用同一批冻结工具链实测“两个都返回量程拒绝且最终字段相同的演练构件，随后一次合法写出”，打印每条调用的见证结论、触及字段、代码区坐标、16 KiB 预算占用与归档复制回查结果。

```sh
node src/main.mjs image candidate
node src/main.mjs run candidate --plan fixtures/full.json --store .receipts
node src/main.mjs run legacy --plan fixtures/legacy.json --store .receipts
node src/main.mjs matrix candidate legacy drift --plan fixtures/full.json --store .receipts
```

工况文件是 schema 1 的 JSON 对象，含 `name`、`target` 和 `cases`。每个工况有短标识 `id`，以及 0–4500 的 `count`、0–50 的 `spread`、50–150 的 `gain`。同一清单最多 32 项，重复标识会被拒绝。目标 `legacy-only` 要求显式旧版，`coexist` 还要求默认查找到新版和显式新版两个入口。

试验通过 `dlvsym`、`dlsym`、`dladdr` 实际查到调用地址和所属构件。以减去运行时装载基址后的地址与原件版本及可执行段比对。旧版产生整数积和单位比例。新版采用百分标定、半数向上，计数大于 4000 时返回 9 且保持输出哨兵不变。设备给出实测读数、状态位和比例。正常返回以外的拒绝也能成为可核对的合格边界。两个范围都要覆盖零值和有效读值，新版还要覆盖上边界、明确拒绝及高档标定。只测温和工况会得到覆盖不足。

## 回查

`run` 返回完整回执编号。CLI 的其他入口如下，`ID` 由回执提供。

| 命令 | 用途 |
| --- | --- |
| `verify ID --store DIR` | 从留存构件和运行证物重算资格 |
| `inspect ID --store DIR --scenario CASE --request VERSION` | 查看单条实测、预期和位置 |
| `code ID --store DIR --scenario CASE --request VERSION` | 查对应指令字节、可执行区和函数摘要 |
| `compare LEFT RIGHT --store DIR` | 区分行为、接口和文件位置变化 |
| `locate LEFT RIGHT --store DIR` | 取首个可确认的输出或入口变动，查看两方的构件证据 |
| `coverage ID --store DIR` | 给出可以填补缺证点的下一组人工工况 |
| `next ID --store DIR` | 按接口汇总需要复核的实际失败及对应工况 |
| `replay ID --store DIR` | 用当前相同的候选和探针重跑固定工况，检查完整编号 |
| `list --store DIR` | 查看可读及受损的回执，支持 `--limit`、`--after` |
| `witness --plan FILE --store DIR [--deadline N]` | 在同一探针进程内跑见证调用序列，逐调用给出写入见证并归档 |
| `witness ID --store DIR [--call CALL]` | 从留存构件原件重算见证结论；`--call` 展开单条事件、指令字节与代码区 |
| `export ID [ID...] --store DIR --packet FILE` | 将最多 12 个回执和其精确原件交接到本地文件 |
| `import --store DIR --packet FILE` | 离线验证整个交换包，再登记独立的回执对象 |

档案用 SHA-256 固定回执及原件身份，同一 ELF 不重复写盘。回执只在原件可用后发布，读取时重算原始数据的结论。重新办理使用同样的二进制并验证本地探针指纹。交换包重用其内共享的原件，内容摘要用于核对一致性。导入先验证所有材料，再逐条原子登记，存储出错后可重送。此工具的原生样本及授权规则只用于合成工位演练。

## 运行见证：拒绝时输出区是否被瞬时写过

原有资格只核对调用结束后的四个字段。新版对 `count > 4000` 返回 9 且保持哨兵 `{-991,-992,-993}`；但若某个内部演练构件在拒绝路径上先写入一组结果、再把缓冲区逐字段还原，末值仍是同一哨兵，结束态检查无法区分“从未触及”和“写过又还原”。

`witness` 子系统为这类问题提供独立的运行见证：

- `fixtures/native/witness.c` 是见证探针。每个调用的 `struct sample_out` 放在独立 mmap 页页首，调用前把该页保护为 `PROT_READ`。构件对输出区的每次存储触发 `SIGSEGV(SEGV_ACCERR)`；处理器记录页内偏移与故障指令 RIP，临时放行该指令并置 `TF` 单步，`SIGTRAP` 处理器在该存储完成后快照 12 字节输出、重新武装只读。因此瞬时写入与还原都会留下有序事件，每条事件含故障偏移、16 字节指令、写后三字段快照和构件归属偏移。
- 探针以 `-rdynamic` 导出自己的 `mprotect` 拦截器，记录 dlopen 构件内触及见证页的保护调用及调用者返回地址；调用后再读 `/proc/self/maps` 的页权限。若构件自行解除守卫（观察盲区），见证不会把它误判成“未写入”。
- Node 侧 `src/witness/` 严格解析帧、用归档 ELF 的程序头把运行偏移回指到文件偏移与 `heat_read` 版本函数体，并逐字节核对探针当时读到的指令；结论只由轨迹和原件重算。

结论分四档，末值相同也可以给出不同结论：

| 结论 | 含义 |
| --- | --- |
| `transient-write-proven` | 完整守卫下抓到写事件，站点全部回指本构件代码区，且末值等于调用前哨兵：证明确有写入并已还原；报告列出触及字段、逐次写后值、符号版本、函数内增量、文件偏移与指令字节核对结果。 |
| `clean-confirmed` | 守卫覆盖整个调用区间且零写事件，末值保持哨兵：可确认输出区未被触及。 |
| `legal-fill-observed` | 正常调用的合法写入被完整记录，写后快照收敛到资格合同读数；该调用仍由原有 `diagnoseRow` 判定为 `qualified`。 |
| `unknown` | 观测不足：例如写事件达到单次上限，或构件在调用内 `mprotect` 解除了只读守卫。档案必须给出不能确认的字节段（默认 `[0,12)`，即 reading/flags/scale 三字段）、原因码和可回查的解除位置；此时不得声称“保持原样”。 |

实测清单 `fixtures/witness-drill.json` 在**同一个 witness 探针进程**内顺序执行三次调用，由 `tools/build.mjs` 构建两个新的良性演练构件：

1. `drill-restore`（`fixtures/native/drill.c` 的 `DRILL_KIND=1`）：拒绝时用 volatile 存储写入演练标记 `0x44524c31` 与 `7/100`，再还原哨兵。见证给出 `transient-write-proven`：6 个事件偏移 `0/4/8/0/4/8`，代码区在 `drill-restore.so` 的 `heat_read@@HEAT_2.0`（入口文件偏移 4384，首条写指令增量 16，指令字节与归档原件一致）。
2. `drill-blind`（`DRILL_KIND=2`）：同样返回 9、终值同为哨兵，但先把输出页 `mprotect` 为可写再写还原。见证给出 `unknown / guard-coverage-lost`：0 个写事件、1 个保护事件（`PROT_READ|PROT_WRITE`，调用者位于 `drill-blind.so` 的 `heat_read@@HEAT_2.0` 增量 53、文件偏移 4453，字节核对一致），调用后页权限 `rw-p`，缺口为整段 12 字节。
3. `candidate` 的 `boost` 合法工况（511/7/125）：同一进程随后执行，原资格仍为 `qualified`、读数 4471；见证为 `legal-fill-observed`，3 个写事件的站点全部属于 `candidate.so`。每调用的事件序号从 1 重新开始，解析层强制帧序号与调用索引配对，拒绝调用的轨迹不会串到后续正常读数。

每次调用的见证文档按规范序列化后硬性限制在 **16 KiB**（清单实测占用 4059/1458/2362 字节），超限在归档前以 `archive-budget` 失败。见证会话写入 `<store>/witness-1/<id>.json`（带 SHA-256 编号与整包指纹），引用的构件原件复用 `<store>/elf-1/<sha256>`，与经典回执共享同一原件库；`witness ID` 会从原件重算资格与全部见证结论，篡改会话或损坏原件都会以 `integrity` 拒绝。`tests/witness.test.mjs` 覆盖三态判定、代码区核对、预算、隔离、CLI 与篡改检测；`tests/witness-acceptance.mjs` 是可独立运行的实测脚本（`npm run witness`），并已接入 `npm run acceptance` 的默认流程与 `node tests/acceptance.mjs witness` 选择入口。



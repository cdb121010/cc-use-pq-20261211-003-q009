
# 供热量测驱动换版台

本地换版台先核对计量构件的 ELF GNU 符号版本，再实际运行同一批合成工况。操作员可据此分别判断旧站能否继续采集、新旧接口能否共存，以及错值来自接口没有兑现还是同版本读数发生偏差。数据使用人工整数。

## 环境与入口

冻结环境使用 Linux x86-64、Node.js 24.22.2、npm 11.19.1、Clang 14.0.6、GNU ld 2.40、glibc 2.36。Node.js 为工具主体。仓库内 C 源是良性原生夹具和动态调用探针，由构建命令在本地生成，不使用第三方 npm 包。

```sh
npm run build
npm test
npm run acceptance
```

`HEAT_BUILD` 可指定探针和合成库的输出目录，默认在系统临时目录使用按当前用户和仓库区分的目录，以便在只读或禁止执行的工作区构建。执行只选择由本项目构建的 `candidate`、`legacy` 和 `drift`。每次开启本地子进程，固定输出大小及等待预算。提高验收深度可在保持固定候选目录的前提下增加合成工况。正式台架使用同一冻结工具链，默认探针等待上限 900 毫秒。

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
| `export ID [ID...] --store DIR --packet FILE` | 将最多 12 个回执和其精确原件交接到本地文件 |
| `import --store DIR --packet FILE` | 离线验证整个交换包，再登记独立的回执对象 |

档案用 SHA-256 固定回执及原件身份，同一 ELF 不重复写盘。回执只在原件可用后发布，读取时重算原始数据的结论。重新办理使用同样的二进制并验证本地探针指纹。交换包重用其内共享的原件，内容摘要用于核对一致性。导入先验证所有材料，再逐条原子登记，存储出错后可重送。此工具的原生样本及授权规则只用于合成工位演练。



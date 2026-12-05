# ext4-fresh-mount-error-fuzz

在**每执行一次就换一张干净 ext4 镜像**的前提下，把三件事接起来：

1. 真实的 syzkaller 输入生成与变异（`prog.Generate` / `prog.Mutate`，含 splice）；
2. 我们自己的 EFI 错误注入（按 `(call, site, occurrence, context)` 精确注入）；
3. 我们的 ext4 公式 checker（运行期不变量判定，作为 oracle）。

目标不是在持久挂载上多跑几个变体，而是让**每一次 `(program, plan)` 执行都从同一张
pristine 镜像开始**：没有上一轮留下的脏目录、没有 journal 残留、没有 `EXT4_ERROR_FS`
粘连、没有学习过的 inode 身份。这样"这一轮发现的缺陷一定是这一轮造成的"是结构性成立，
而不是靠统计推断。

父实验：[`ext4-counter-trace`](../ext4-counter-trace)（checker 本体）与
[`ext4-counter-trace-fault-injection`](../ext4-counter-trace-fault-injection)（持久挂载上的
checker + 注入）。本实验复用后者的 kernel、EFI 会话协议、轨迹/checker 分析器，
只替换"执行单元"和"生成/变异/调度"。

## 与父实验的差异

| 维度 | ext4-counter-trace-fault-injection | 本实验 |
| --- | --- | --- |
| 文件系统状态 | 整个 campaign 一个持续挂载，根目录跨轮累积 | 每次执行一张新镜像、一次新挂载 |
| 程序长度 | 固定 `-calls`，短程序用 `independent_fill` 补齐 | 每次从 `[min,max]` 采样，syzkaller 自己决定实际长度 |
| syscall 集 | 21 个 | 64 个（见 `config/syscalls.json`，7 组） |
| splice | `Mutate(..., corpus=nil)`，splice 永不触发 | 传入 lane I 语料，splice 权重真正生效 |
| 语料 | 只收"新 error 序列" | 双车道：lane I 收新覆盖输入，lane E 收新错误覆盖/错误序列 |
| 覆盖反馈 | 无（只用 error 序列） | KCOV PC/edge 特征集，只由空计划执行更新 |
| checker 归因 | 需要 `mount_dirty_before` 这类启发式 | 挂载即 pristine，`before` 不干净直接判为 harness 故障 |
| 离线 oracle | campaign 结束后一次 `e2fsck -fn` | 每个变体一次 `e2fsck -fn` |

## 执行单元

一次执行固定为：

```
cp base.ext4 image.ext4
losetup --find --show image.ext4
mount -t ext4 /dev/loopN /mnt/fuzz
mkdir 种子树 (file0..file3, dir0, empty0, srcdir, dstdir)
[snapshot-before, state-before, invariant-before]
tracing_on=1
workload   (一个 program + 一个 fault plan，EFI 会话在 workload 进程内)
tracing_on=0
[invariant-after, snapshot-after, state-after]
umount / losetup -d
e2fsck -fn image.ext4
```

`base.ext4` 在整个 campaign 只生成一次，用固定 `-U uuid` 和 `-E hash_seed=` 格式化，
并设置 `E2FSPROGS_FAKE_TIME=1700000000`。不加这个变量时 `mke2fs` 会把当前时间写进
`s_mkfs_time`/`s_wtime`/inode 时间，两次格式化必然不同——宿主上同一秒内跑两次会
"碰巧相同"，guest 的自检（间隔数秒）才把这个前提拆穿。
campaign 启动时 guest 会**连续格式化两次**并比较 sha256，不一致直接中止
（`base-image.txt` 记录 `sha256=` 与 `verify_sha256=`）。因此"逐字节可复现"是被
验证的前提而不是假设：同一 campaign 的每个变体、不同 campaign 之间，
镜像字节相同（短测的三次 campaign 都是 `9e77fcb6…`）。`round-context.json` 记录
base 的 sha256，`image.sha256` 记录每个变体实际使用的副本，两者不一致会被判为
harness 故障。

挂载之后创建的种子树（`file0`、`dir0` 等）当然带有各自的访问时间/修改时间，
这部分不属于镜像字节，也不进入 checker 的计数器快照；checker 比较的是
`target-{before,after}.json` 里的分配/引用/命名空间计数器。

程序的工作目录是挂载根（`CT_ROOT=/mnt/fuzz`，`ct_init` 会 `chdir`），
`openat$dir(AT_FDCWD, "./")` 拿到的就是这张镜像的根。syzkaller 的 filename 生成器
显式拒绝绝对路径和以 `..` 开头的路径（`prog/rand.go: escapingFilename`），
所以生成的 program 不可能越过这张镜像去碰 guest 根盘。

## 两条车道与归因规则

**Lane I（输入）**：空计划执行。

```
new_pcs   = PCs(本次)   - PCs(此前所有空计划执行)
new_edges = edges(本次) - edges(此前所有空计划执行)
```

任一非空 → program 进入输入语料（`corpus/<id>.syz`），并成为后续 `Generate/Mutate`
的父本和 splice 语料。

**Lane E（错误）**：非空计划执行。

- `ErrPt = (site_id, context)`，即 EH-Fuzz 的"错误位置 × 调用上下文"；
- `ErrSeq` 的另一视图是 `(site_id, context, result_class)`，即"这个错误点上出现
  过哪种返回类别"（`errno:-12`、`null`、`zero`…）。
- 计划身份仍是四元组 `(call, site_id, occurrence, context)`，但它只用于**精确定位
  注入点**，不参与覆盖率判定：`occurrence` 是执行期属性，`injected` 是来源标记，
  两者都不进 ErrSeq。否则每次成功注入都会被算成"新错误覆盖"，`N` 次无新覆盖的
  切换规则就永远不会触发。
- 两者任一出现新元素 → `(program, plan)` 进入 error pool，并用单点翻转继续扩展计划空间。
- 发现执行（空计划）也会把自己到达的 ErrPt/ErrSeq 登记进已覆盖集合，但**不算准入**：
  它只是保证第一个变体不会把"发现阶段就已经走到的错误点"当成新覆盖来领功。

**归因规则（结构性，不是启发式）**：只有空计划执行可以更新 Lane I 的 PC/edge 集合。
注入执行里出现的覆盖只记录为诊断（`feedback.json` 的 `coverage` 字段），永远不进语料。
因此"某个输入因为覆盖了新代码而被留下"这件事，不可能由注入路径代劳。

两个 lane 都可以产出 checker finding，且 finding 与语料准入分开计数：
在 pristine 挂载上，空计划执行里出现的任何不变量违反也是真实缺陷（`attribution=program`），
不会因为"这一轮没注入"而被丢掉——这正是父实验 `invariant_delta(injected=False)` 会跳过的情况。

## 调度

按 EH-Fuzz 的贪心策略、以 program 为单位交替：

1. 新 program 先做一次**空计划发现执行**（lane I）：拿到 KCOV 特征集、合资格错误点，
   以及该 program 可达的错误点列表；
2. 对这个 program 连续做**错误变体**（lane E），每次取计划队列里的一个计划；
3. 队列耗尽、达到变体上限、或 **该 program** 连续 `N` 次变体没有新 error coverage，
   就结束主队列阶段，再执行独立预算的基线双点抽查，之后回到第 1 步做输入变异。
   `N` 就是 `--switch-after`；不传时
   默认跟随 `--variants-per-program`，所以**建议显式传**（见"构建与运行"）。

> 2026-11-30 修正：`N` 原来是 **campaign 级**计数器，时间模式下硬编码为 3。
> 结果是每个 program 的第三个变体就是它的最后一个：3 小时运行里 182/259 个
> program 恰好停在 3 个变体，137 个有 ≥6 个候选点的 program 一共留下 1747 个
> 候选点没试过。现在 `stagnant` 挂在 `Program` 上，默认切换阈值跟随
> `--variants-per-program`。

开着 `--sweep-seeds` 时，第 1 步对每个种子各做一次（全部在第一个生成程序之前），
但它们不立刻进入第 2 步：种子被停车，等最后一个种子也完成发现后，再按发现顺序
逐个执行第 2、3 步。这样"sweep 先跑完"与"每个种子都拿到自己的注入预算"同时成立；
旧实现只保留最后一个种子的队列，前 13 个种子的可达点从未被注入（见"已知边界"）。

主计划队列是 FIFO：发现执行结束后，按该 program 报告错误点的顺序生成单点计划，
排除已退休点；取队首执行，新生成的证据双点计划追加到队尾。不按 modelled 站点
重排序。退休只摘除单点计划，不删除包含退休点的双点计划；基线抽查使用独立队列。

**每个可达错误点先各试一次**（`--cover-all-points`，默认开）。发现执行报了 15 个
可达点、却在第 6 个变体就走，等于只测了它能触达的 40%，而且测到的永远是队列开头那
几个——这正是"每个 program 都在那三个出口上打转"的成因。所以主队列预算是
`可达单点计划数 + --variants-per-program`：前面一整轮单点扫描，扫完再给
`--variants-per-program` 次组合机会（否则单点扫描会把整个预算吃光，队尾的配对计划
一次也轮不到）。扫描期间"没有新覆盖"本来就是瞄准已知出口的预期结果，stagnation 不
能提前结束它；扫描结束那一刻计数器归零，组合阶段重新计时。`--no-cover-all-points`
退回主队列纯上限语义。独立抽查预算另计，见下节；退休摘除和 campaign 总预算仍可
让部分单点未执行，扫描预算不保证所有计划实际命中。

`--modelled-sites`（默认 `588,589,590,591`，即 `add_dirent_to_buf` / `ext4_rmdir` /
`__ext4_unlink` / `ext4_rename` 里的 `ext4_mark_inode_dirty`）**只用于报告分类**：
`report.json` 把剩余未试计划拆成 `untried_modelled` / `untried_unmodelled`，因为两者
的意义不同——前者是"确定会被 checker 看到的预算"，后者是"只能靠 e2fsck 兜住的预算"。
未建模的出口不是坏计划，只是它的缺陷需要离线 oracle 才能确认。

> 2026-11-30 剪枝实验（已撤销）：中间版本曾只围绕 588/589/590 造计划，理由是
> "618 次不含这四个站点的注入零缺陷"。那个理由有循环论证——618 次是在**已经按
> modelled 排序**的队列里跑出来的，未建模站点拿到的变体数本来就被压低了。撤销后
> 的 26 次执行对照（seed 7）直接否定了它：13 个未建模计划贡献了 **48 个新错误点**
> （全部 69 个的 70%），10 个含 modelled 站点的计划只贡献 21 个。缺陷（8 条）确实
> 只出现在 modelled 计划上，但错误覆盖——Lane E 的准入信号——主要来自未建模出口。
> 剪掉它们等于砍掉大部错误覆盖，且让"未建模出口能否产出缺陷"这个问题永远无解。

### 双点生成与独立抽查

当前实现只从**单点执行**扩展双点，不从双点继续扩展，也不要求本轮有新增错误覆盖。
旧实现曾把当前计划与发现阶段的每个候选点配对；现在分为两种来源：

- **`pair_evidence`**：读取本次单点执行的 `joint.jsonl`，保留全部 error-enter
  事件及其 `order`。只有 round 完整、证据有效且唯一实际注入的 anchor 与单点计划
  一致时，才选择 anchor **之后**仍满足 `eligible && allowed && supported` 的事件
  作为 partner；按轨迹顺序生成、去重后追加到主队列。顺序依据是事件 `order`，
  不是站点编号或计划排序；同一 call 内的后继也可入选。证据缺失或不一致时不生成
  这类双点；双点执行时是否仍能全部命中，需要重新验证。
- **`baseline_audit`**：在 discovery 候选列表中，收集位于 anchor 后面、未进入上述
  合资格后继集合且未见过的候选对。记录排除原因 `not_eligible_after_anchor` 或
  `invalid_pair_evidence`。主队列因预算、停滞或队列耗尽而结束后，按
  `SHA256([seed, program_id, pair])` 排序确定性抽样，使用独立 `audit_queue` 执行。

`pair_evidence` 使用主队列的扫描后预算 `--variants-per-program`，受
`--switch-after`（以及启用时的 `--root-switch-after`）约束。
`baseline_audit` 每个 program 最多执行 `--pair-audit-budget` 次，默认 **1**，
`0` 关闭；它只增加 `audit_used`，不占 `variants`，也不更新主队列的停滞计数。
所以主队列停止后仍有抽查机会，但两路都消耗 campaign 总执行次数和墙钟预算，
总预算耗尽时不会保证抽查跑完。没有足够候选时也不会补足抽查次数。

**抽查限制**：这是对已收集的“被证据筛掉的基线后继对”的有限抽样，不是全部候选对
的穷举，也不覆盖仅因 `--combo-fanout` 截断的合资格 partner；未执行单点的 anchor
也不会贡献抽查候选。抽查零 finding 不能证明筛选无漏报或被排除组合安全；
确定性抽样也不保证注入路径逐轮稳定。

历史上 3 小时运行里 836 个计划只有 20 个是双点，是因为当时只在 `novel` 时才扩展
队列，631 次零产出注入没有子计划。这些历史数字不代表当前双点生成策略的表现。

### 实际命中与来源指标

`actual_hits` 是 `report.plans` 中 `status=injected` 的四元组与请求计划的交集，
不使用 session 的注入总数推断某个点已命中。只有 `complete=true` 的 round 才给
实际命中点增加 `pair_injections`、根因证据及退休计数；双点只命中一个点时，漏点
不领根因、不累计退休次数。根因仍按 `(site_id, signature)` 记账，不能据此认定
两个故障存在交互因果关系。

`executions.jsonl` 记录 `source`、`parent_run`、生成原因、anchor/partner 顺序、
`actual_hits`、`full_hit`、`success`、`new_signature` 和 `parent_signature_differs`。
其累计 `sources` 与 `state.json` / `report.json` 的 `sources` 按
`baseline`（空计划）、`single`、`pair_evidence`、`baseline_audit` 分组：

| 指标 | 当前口径 |
|---|---|
| `executions` / `seconds` | 该来源执行次数 / 各次执行耗时之和 |
| `full_hits` / `full_hit_rate` | 非空计划全部点实际命中的次数 / 该来源执行次数；不要求 round 完整 |
| `successes` | 全部点命中且 `complete=true` 的次数，不表示发现缺陷 |
| `successes_per_hour` | `3600 × successes / campaign 已用墙钟秒数`，不是除以该来源的 `seconds` |
| `findings` | 该来源有 finding 的执行次数，不要求全命中或 round 完整 |
| `new_signatures` | 首次记录的 campaign 全局缺陷签名数，不是来源内去重，也不等于新根因 |
| `parent_signature_differences` | 与生成该双点的父单点执行签名不同的次数；出现或消失 finding 都算变化 |

空计划的 `full_hit` / `success` 均为 false。签名指标不以成功注入为前提，父签名
变化也不证明发现新缺陷；比较两种双点来源时应同时看命中率、成功次数、耗时和签名。

## 缺陷计数

`report.json` 给出三个必须分开读的口径：

| 字段 | 含义 | 2026-11-30 实测 |
|---|---|---|
| `findings` | 每次执行的记录 | 485 |
| `defects` | 按 `(e2fsck 类, checker 模型)` 去重 | 15 |
| `root_causes` | 按 `(site_id, 签名)` 去重 | 40 |
| `redundant_findings` | 有 finding 但没证明任何新根因 | 470 |

签名相同但出现在两个不同出口上算两个根因：`add_dirent_to_buf` 和 `ext4_rmdir`
都能留下错误的父目录 link count，但它们不是同一个缺陷。

`defects` / `confirmation.json` 的分组键是 `signature_key`，即
`(sources, models, e2fsck)` 三组排序元组，**不含 `injected`**。`injected` 是这次
执行有没有计划，不是缺陷身份：2026-12-01 那轮的空签名桶因为一条 finding 来自
空计划执行而被拆成两个 defect。

`--confirm-findings N` 在 campaign 结束后对每个缺陷签名重放 N 次，写
`confirmation.json`（`reproduced/attempts_with_fault`，另记
`precondition_not_met`）。finding 本身都是单次执行，能否复现决定了后续该查 ext4
还是查注入契约。重放里若计划点根本没被走到（同一 call 内两个注入点，第一个故障
改变了控制流），那一次不计入分母——见"3 小时正式 campaign"一节。

### 根因耗尽摘除（`--pair-stale-after`，默认 12）

2026-11-30 那轮 1,566 次注入只落在 79 个 `(site_id, context)` 上（19.8× 重放），
其中 53 个点**整轮从未产出任何 finding**，占了 629 次注入（40%）。这些点的故障
checker 和 e2fsck 都不说话，继续给它们预算只是把"162 findings/小时"这个数字做大。

规则：某个 `(site_id, context)` 累计注入 `--pair-stale-after` 次仍没有产出过任何
根因，就从所有 program 的计划队列里摘掉对应的单点计划（`retire_pairs`），
双点计划保留。计数只来自完整 round 的实际命中。**已经产出过根因的点
永远不退休**——588 的第 4 个签名要到第 103 次注入才出现，一个"连续 N 次无新根因"
的规则会把它连同另外 12 个根因一起杀掉。

参数是用 `scripts/replay_dedup.py` 在真实数据上回放选出来的，不是估的：

```
$ python3 -I scripts/replay_dedup.py results/fm-ioctl-20261130-1230 --sweep 4,8,12,16

stale_after  injections  kept  findings  sigs  roots_lost
          4        1010   64%       595    15           3
          8        1112   71%       601    15           1
         12        1166   74%       604    15           0
         16        1205   77%       604    15           0
```

12 是能保证"零根因损失"的最小值：注入降 26%，15 个签名和 40 个根因一个不少。
`--mode pair`（连续 N 次无新根因即退休）作为被否决的方案保留在脚本里，它在
`stale_after=8` 时把注入砍到 25% 却**丢掉 13 个根因**。

### 组合扇出（`--combo-fanout`，默认 8）

当前上限约束每次单点执行生成的 `pair_evidence` 子计划数，`0` 表示不限；
不约束单点扫描，也不替代独立的 `--pair-audit-budget`。

组合计划只占 9% 的执行（145/1,574）却产出 49% 的 finding（238/485），所以生成器
留着；扇出上限只是防止单个点被无限配对。**它不约束单点扫描**：2026-11-30 那轮
24 个"可达但从未注入"的点里有 15 个位于候选列表第 8 位之后，扇出若也作用于扫描，
盲区只会更大。这一点写在 `tests/test-ledger.py` 里守着。

## BUG-INVENTORY 可检测性（2026-12-01）

`BUG-INVENTORY.md` 的 16 个条目逐个对照 checker 模型、站点表和实测覆盖，结论是
**能检测什么由"缺陷点上有没有站点"决定，而不是由模型数量决定**。

已能在运行中检测（含本轮新增）：

| Bug | 站点 | 状态 |
|---|---|---|
| rmdir 父 nlink | 589 | 已有，60+ findings |
| unlink nlink | 590 | 已有，36+ |
| rename 源/目标 | 591 | 已有，65+ |
| mkdir 计数 | 588 | 已有 |
| **chmod ACL/mode 分裂（R-ACL-MODE）** | 无需站点 | **本轮打通**：checks=1 / violations=1 |
| **linkat nlink** | **594（新）** | 本轮打通：entered=4, allowed=4 |
| **punch hole** | **595（新）** | 本轮打通：entered=2, allowed=2 |
| **collapse range** | **596（新）** | 本轮打通：entered=2, allowed=2 |
| **group extend** | **593（新）** | probe 打通（entered=2, allowed=2）；campaign 需要 128 MiB/24576 几何 |
| **group add** | **597（新）** | probe 打通（entered=2, allowed=2）；campaign 需要 192 MiB/32768 几何 |
| extent 增深 i_blocks | 67（已有） | 本轮用新种子打通：entered=2, allowed=2 |

> 2026-12-01 修正：上表的 "打通" 是 `probe-site.py` 用专门镜像参数跑出来的结果，
> 不等于 campaign 里可达。那一轮 3 小时 campaign 固定 64 MiB whole-device，
> 593/597 全 campaign 0 候选；596 只有 collapse-range 种子发现执行报出的 1 个
> 候选，又因为 seed sweep 丢弃前 13 个种子的队列而从未被注入。现在
> `syzgen/seeds/geometry.json` 让每个需要特殊镜像的种子自带几何，seed sweep 也会
> 恢复每个种子的计划队列；短测里 group-add 的 discovery 候选已包含 597、
> group-extend 已包含 593。

开启 `--sweep-seeds` 后的一轮 60 次 campaign（2026-12-01）：

```
findings=21  defects=12  signatures=12  roots=21  redundant=2
funnel: reached 796 -> supported 199 -> gate_open 117 -> candidate 30 -> injected 30
__ext4_link (594): candidates 34, injected 2
```

对照：同规模（40 次）但不跑种子的 campaign 只有 `findings=4 defects=2
signatures=2`，且 593-597 全部 0 候选。差别不在调度，在于种子有没有被原样执行。

R-ACL-MODE 需要两个前置条件，都不在种子里：
`tests/acl-prep` 在 mount 后建 A/B 共享 ACL block（必须在填满之前，否则
`fsetxattr` 自己先 ENOSPC），然后 `--prefill` 循环追加到满。跑法：

```sh
python3 -I tests/probe-site.py --syz syzgen/seeds/acl-mode.syz --site 221 \
  --image-size 32 --prefill 100
```

> 2026-12-02 补充：这个前置条件不是逐轮确定的。`prefill` 用 4 MiB 追加到最后
> 一次失败为止，最后那次是短写，于是同样的 `prefill_rounds=6` 会停在 26964 /
> 26968 / 26972 used KiB。受控重复（一张 base、一个程序、4 轮）复现了这个离散度。
> 它不解释全部漏点（见下面组合计划一节），但意味着**依赖 ENOSPC 前置条件的种子
> 天生只能在部分轮次里到达目标点**。`round-context.json` 的 `prefill` 字段记录每轮
> 实际结束状态，确认重放会把未到达的尝试记为 `precondition_not_met`。

group add（597）的种子调通记录，因为两个坑都不显然：

* 结构体字面量要 **7 个值**（第 8 个槽位是 parser 自己插的 padding），且**最后
  一个值不能写 0 或 0x0**——解析器把 i16 的 0 当作结构体终止符吃掉，报
  "missing fields"。写 `0x1` 可以，内核不校验 `ext4_new_group_input.unused`。
* 镜像必须是 `--image-size 192 --fs-blocks 32768`：`verify_group_input()` 拒绝
  "最后一组没填满"的文件系统，所以文件系统必须正好是一整个
  `EXT4_BLOCKS_PER_GROUP=32768`，而设备给到 49152 留出 slack。
* 三个块号必须是新组元数据区**之后**：`0x8000` 会撞上
  `Block bitmap (32768) in GDT table (32768-32784)`，要用 `0x8011/0x8012/0x8013`。

## 拦截漏斗
`report.json` 的 `funnel` 把"到达一个出口"到"故障真的注入"之间的五段全部记下来，
每段按 `(site_id, context)` 去重并在整个 campaign 上取并集：

```
reached -> supported -> gate_open -> candidate -> injected
```

2026-11-30 那轮是 `1,017 -> 194 -> 191 -> 103 -> 79`。"我们触达了 1,017 个错误点"
和"我们能在 79 个点上注入"都是真的，只有后者描述这个 campaign 能做什么。

`guard_blocked` 按 guard 表达式归类，说明每类拦了多少：

| 类别 | 含义 | 该怎么做 |
|---|---|---|
| `unsupported_contract` | guard 就是字面量 `false` | 36 个 `requires_stateful_failure_model` 站点，一次性故障表达不了，改不了 |
| `never_eligible` | 连 `efi_formula` 都没跑 | 不在 target device 上，或没有活跃的 native call 窗口 |
| `quota` | `sb_any_quota_loaded` 为假 | `--mount-options usrquota,grpquota`（见下） |
| `buffer_dirty` | `!buffer_dirty && !buffer_jbddirty` | 页面状态没到，需要改种子 |
| `crypt_verity` | `IS_ENCRYPTED` / `IS_VERITY` | 种子树里没有加密/verity 文件 |

注意这是**每轮求和的事件数**，不是去重后的点数。两者回答不同问题：事件数说"在
这一类上重复被挡了多少次预算"，点数说"能解锁多少个新出口"。2026-11-30 那轮 quota
占事件数 51%，但去重后只对应 30 个点——quota 是高频被挡、低频解锁。

## 镜像特性集（`--features` / `--mount-options`）

默认 `-O ^orphan_file` 让 base 镜像保持历史 sha256 `9e77fcb6…`。其他特性集都会
改变这个 sha，所以每次切换必须重新做 A/B，不能和历史轮次直接比。

| 名称 | mke2fs -O | 解锁什么 | 实测 |
|---|---|---|---|
| `orphan` | `orphan_file` | `orphan_file_entries` 模型 | checks 0 → **128** |
| `quota` | `^orphan_file,quota` | 30 个 `sb_any_quota_loaded` 站点 | 5 个站点首次注入（基线 0） |
| `inline` | `^orphan_file,inline_data` | inline 数据路径 | 模型仍 0，见"已知边界" |
| `ea_inode` | `^orphan_file,ea_inode` | 外部 EA inode | 模型仍 0（来自违反计数器） |

`--mount-options usrquota,grpquota` 会自动把 `quota` 特性加进格式参数——挂载选项
和格式特性必须一致，否则挂上去的是一张 quota 路径不可能工作的文件系统。

**quota 不需要 quotaon。** ext4 在挂载时若镜像带 quota 特性且不是只读，会自己调
`ext4_enable_quotas()` 设上 `DQUOT_USAGE_ENABLED`，这正是 `sb_any_quota_loaded()`
读的标志。Guest 镜像里没有 `quotacheck`/`quotaon`，也不需要——`guest-round.sh` 只在
工具存在时才调用它们。验证方式是挂载横幅 `Quota mode: journalled` 和站点 149/152
变成 `injected=1`。

### 每种子镜像几何（`syzgen/seeds/geometry.json`）

一个种子的字面量是相对一张具体文件系统写的，几何不是 campaign 全局常量。
`geometry.json` 给需要特殊镜像的种子声明 `image_size` / `fs_blocks` / `features` /
`prefill`，`--sweep-seeds` 在启动时按每个唯一组合各格式化一张 base 镜像：

| 种子 | 几何 | 解锁 |
|---|---|---|
| `group-add` | 192 MiB 设备 / 32768 blocks / `^orphan_file` | 597（`ext4_setup_new_descs`）；`verify_group_input()` 要求最后一组正好填满，设备留一个空组 |
| `group-extend` | 128 MiB 设备 / 24576 blocks / `^orphan_file` | 593（`ext4_group_add_blocks`）；ioctl 只能扩进设备有、文件系统没有的块 |
| `acl-mode` | 32 MiB / `prefill=100` | R-ACL-MODE；`tests/acl-prep` 先建共享 ACL 块，再填满文件系统 |
| `large-xattr` | 64 MiB / `^orphan_file,ea_inode` | xattr block refs / 外部 EA inode 的前置条件 |

种子 feature 与 campaign feature **合并**而不是替换：`--mount-options
usrquota,grpquota` 给所有镜像加 `quota`，种子的 `ea_inode` 覆盖不能把 quota 丢掉，
否则这张镜像挂不上 campaign 的挂载选项。每张 base 仍各自格式化两次并比较
sha256；`base-images.json` 记录每张镜像的 sha256、几何和来源种子。默认 64 MiB
镜像的 sha256 保持 `9e77fcb6…` 不变。

`group-add`/`group-extend` 的发现执行会在 checker 里产生
`trajectory_snapshot_discontinuity`：resize 在区间内改变了文件系统几何，快照轨迹
本来就无法配对。这不是 harness 失败，也不是缺陷；`analysis.py` 只在同时满足
**（1）** 只有这两个 consequence blocker、**（2）** 分类里没有
`persistent_mismatch` / `operation_exit_mismatch`、**（3）** 该轮没有 finding
时，才把它们记入 `checker_excused_blockers`，round 保持可用。带 finding 的
round 不豁免——campaign 只给 `complete=true` 的 round 记根因，豁免一条有缺陷的
round 等于把它从 `root_causes` 里悄悄删掉；不豁免则保持原有行为（finding 仍在
`findings` 里，ledger 不记账）。

## 程序生成

`syzkaller` 固定在 `6969b60153460da4b3825af4a5de94b74d26bbc7`（与父实验同一个
`tools/src/syzkaller-master`）。

- 长度：`-length-mode uniform|geometric|fixed`，默认在 `[--min-calls, --max-calls]` 均匀采样。
  没有 `independent_fill`：程序有多长就是 syzkaller 生成/变异出来的长度。
- 变异：`p.Mutate(rs, ncalls, ct, nil, corpus)`，父本来自 lane I 语料，`corpus` 让
  splice 真正生效；父本先裁剪到采样长度，长度必须在 `[min,max]` 内，否则重试，
  失败则退回 `Generate`。
- 每个 program 至少含一个 mutating syscall（`config/syscalls.json: mutating`），
  否则重试：只读程序很难走到 ext4 的错误处理。
- 每个 program 至少含一个 **gate** syscall（`config/syscalls.json: gate`，即
  `mkdirat/unlinkat/rmdir/renameat2/linkat/symlinkat/mknodat`）。这不是可选项：
  `ext4_efi_before` 只会在**同一次被追踪 syscall 窗口内先出现过 ext4 counter
  formula** 之后才把 site 标为 eligible，而在一张刚格式化、只有种子树的新镜像上，
  只有命名空间变更能稳定产生 formula。没有 gate call 的 program 能刷覆盖率，
  但 `candidates` 恒为 0，注入车道根本无法启动（短测里就出现过 12 次全空转）。
- 种子语料：`syzgen/seeds/{namespace,shared-contention,file-state,inode-attr,ioctl}.syz`
  同时用于三处——嵌入二进制后作为 `BuildChoiceTable(seeds, usable)` 的先验
  （syzkaller 自己就是这样用 seed corpus 偏置生成的）、campaign 启动时复制进
  `corpus/`（`method: "seed"`，不计入覆盖准入）、以及 mutation 的初始父本。
  它们逐行对应 `guest-round.sh` 在每张新镜像上重建的种子树路径，所以不依赖持久
  挂载状态。`inode-attr.syz` 是 2026-11-30 加的：没有它，choice table 只会长出
  命名空间程序，和 checker 钩子同函数的 40 个可检查出口里有 37 个（`ext4_setattr`
  的 222-225、`__ext4_ioctl` 的 265-282、`__ext4_new_inode` 的 148-152）
  整个 3 小时运行都没有成为过候选。
- `ioctl.syz` 同一天加，原因更具体：**光把 16 个 EXT4/FS ioctl 加进 allowlist 不够**。
  `BuildChoiceTable` 的权重来自种子语料，而原有两个种子都不含 ioctl，
  所以先跑的 30 次验证里生成的 ioctl 调用数是 **0**。加了这个种子之后，
  从它变异出的程序稳定含 7–12 个 ioctl，`__ext4_ioctl` /
  `ext4_ioctl_getuuid` / `ext4_ioctl_setlabel` / `ext4_ioctl_getlabel` 这四条路径
  第一次被真正走到（此前 3 小时运行里是 0）。
  种子的每一行都是用 syzkaller 自己生成后再取出的原样编码，不是手写的——
  手写的 `fiemap` / `fsmap_head` 结构体字段数对不上，会在 `prog.Strict`
  反序列化时直接失败（`missing struct fiemap_extent fields 5/6`），
  而这条路径只在 campaign 启动的 `seedPrograms()` 里才会执行。
- 元数据只记录真实来源：`fresh_generate` / `parent_retained` / `mutation`，
  外加 `parent.sha256`、`splice_corpus_size`、`allowlist_sha256`、
  `seed_corpus_size`、`has_gate_call`。

### syscall 集（21 → 64）

按"是否只能落在挂载点内"筛选：`fd_dir` 资源及其派生的 `fd`，或者相对 cwd 的路径。

| 组 | 内容 |
| --- | --- |
| producer | `openat$dir`, `openat` |
| namespace | `mkdirat`, `unlinkat`, `rmdir`, `renameat2`, `linkat`, `symlinkat`, `mknodat` |
| metadata | `statx`, `fchmodat`, `fchownat`, `faccessat2`, `readlinkat`, `getdents64`, `name_to_handle_at` |
| data | `close`, `read`, `write`, `pread64`, `pwrite64`, `lseek`, `ftruncate`, `fallocate`, `fsync`, `fdatasync`, `sync_file_range`, `copy_file_range`, `sendfile`, `fadvise64`, `flock` |
| inode | `fchmod`, `fchown`, `fstat` |
| xattr | `setxattr`, `getxattr`, `listxattr`, `removexattr`, `fsetxattr`, `fgetxattr`, `flistxattr`, `fremovexattr` |
| ioctl | `FS_IOC_GETFLAGS`, `FS_IOC_SETFLAGS`, `FS_IOC_FIEMAP`, `FS_IOC_SETVERSION`, `FS_IOC_FSSETXATTR`, `FITRIM`, **`EXT4_IOC_GETFSUUID`, `EXT4_IOC_SETFSUUID`, `EXT4_IOC_SWAP_BOOT`, `EXT4_IOC_GET_ES_CACHE`, `EXT4_IOC_CLEAR_ES_CACHE`, `EXT4_IOC_CHECKPOINT`, `EXT4_IOC_PRECACHE_EXTENTS`, `EXT4_IOC_MIGRATE`, `EXT4_IOC_MOVE_EXT`, `EXT4_IOC_GETSTATE`, `EXT4_IOC_GROUP_ADD`, `EXT4_IOC_GROUP_EXTEND`, `EXT4_IOC_RESIZE_FS`, `FS_IOC_GETFSMAP`, `FS_IOC_SETFSLABEL`, `FS_IOC_GETFSLABEL`** |

> 2026-11-30 扩 ioctl 组（6 → 22）：原因不是"程序序列不够复杂"，而是这些
> syscall **根本不在 allowlist 里**，syzkaller 再怎么变异也生成不出来。3 小时运行
> 的可达性统计：233 个 supported 站点里只走到过 44 个（19%），未走到的 189 个中
> 63 个在 mount/init 路径（挂载后任何 syscall 都到不了，不是 fuzzer 的问题），
> 剩下的 126 个里有 41 个集中在 ioctl 路径——`__ext4_ioctl` 13 个、
> `ext4_ioctl_getuuid` 4 个、`swap_inode_boot_loader` 4 个、`ext4_ioctl_setuuid` 3 个、
> `ext4_ioc_getfsmap` 3 个、`ext4_generic_attr_store` 5 个等。
>
> 只加参数全部内联定义的命令，**没有一个会解析到 syzkaller 的 time/poll 伪类型**，
> 所以不会像 `utimensat` 那样把无关 syscall 拖进每个 program。
> 查询类（`GETFSUUID`/`GET_ES_CACHE`/`GETSTATE`/`GETFSMAP`/`GETFSLABEL`）在组里但
> **不在 `mutating` 里**——那 10 个会真正改变磁盘或内存状态的才计入 mutating，
> 否则一个只读程序就能满足"必须有一个变异调用"的要求。

新增的调用必须同时扩展运行时的身份解析，否则 EFI 轨迹分析会把这些 syscall 内的
ext4 事件判成 `event_on_other_device`。`tests/syz-runtime.h` 相对
`ext4-counter-trace/tests/syz-runtime.h` 的改动只有四处：

1. `ct_data_fd_call` / `ct_inode_fd_call` 增加新的 fd 形参与 `ioctl$*` 前缀；
2. 新增 `ct_dirfd_path_call`（`(dirfd, path)` 形）与 `ct_relative_path_call`
   （cwd 相对路径，用于 `setxattr` 一族），接进 `ct_inode_identity`；
3. **目录 fd 重绑定**（见下节）；
4. `ct_stable_data_fd` 的最后兜底会新建 `./file0/repair`：
   程序可能把两个种子文件都设成 immutable 或删掉，fresh mount 下重开是安全的，
   而且这次 open 发生在任何被追踪的 syscall 窗口之外，不会被记进 EFI 轨迹。

### 目录 fd 重绑定（一定要看懂这一条）

`prog.Generate` / `prog.Mutate` 会生成**没有生产者**的资源引用：例如一个 program
里有 `mknodat(dirfd, ...)` 却没有 `openat$dir`，syzkaller 就把 `dirfd` 填成默认值
`-1`，syscall 在 fd 查表阶段就返回 EBADF，**根本进不到 ext4**。对覆盖率 fuzzer 无所谓，
对错误注入实验则是空转。

因此运行时把"悬空的 `fd_dir`"重绑定到挂载根目录的 fd（`ct_stable_dir_fd()`），
并把每次重绑定计入 `dir_repairs`、写进 `CT_SYSCALL` 标记的 `dir_repaired=` 字段。
`AT_FDCWD`（`ct_init` 已经 chdir 到挂载根）和任何真实目录 fd 都原样保留，不做替换。
`feedback.json` 的 `adaptation` 字段给出每个变体的 `dir_repairs` / `fd_repairs`，
报告必须用它区分"程序自己打开了目录"和"运行期把悬空引用接到挂载根"。
这是执行侧的适配（与父实验对失效数据 fd 的 `ct_repair_fd` 同一类），不是生成器的一部分。

## 构建与运行

所有命令都在 `experiments/ext4-fresh-mount-error-fuzz/` 目录下执行。第一次先编译生成器
（只需要一次，改了 `syzgen/*.go` 才需要重编）：

```sh
sh scripts/build.sh                       # 生成 build/ctf-syzgen
```

不启 VM，只验证"生成 → 插桩 → gcc 静态编译"这条链路：

```sh
python3 -u scripts/fuzz.py /tmp/gen-check --generate-only 8
```

真正跑 campaign（前台运行，进度实时打进终端）：

```sh
cd /home/ikun/fuzzing-orcle/experiments/ext4-fresh-mount-error-fuzz
python3 -u scripts/fuzz.py /tmp/fm-run --executions 12 \
  --seed 11 --min-calls 3 --max-calls 10 \
  --variants-per-program 5 --switch-after 3 2>&1 | tee /tmp/fm-run.log
```

终端里会依次出现：

```
base image sha256=9e77fcb6...
campaign budget=12 switch_after=3 mutate_prob=0.8
[I] run=1 program-0000 calls=8 Mutate new_pcs=4250 new_edges=4799 candidates=9 -> admitted
[E] run=2 program-0000 plan=1 injected=1 new_points=11 new_returns=12 -> admitted
...
```

`[I]` 是空计划发现执行，`[E]` 是错误变体，`candidates` 是这次执行给出的可注入点，
`injected=1` 表示计划真的命中并注入了。每次执行约 5 秒；首次启动要先等 guest
开机（约 1 分钟）和两次 base 镜像格式化。中途按 `Ctrl-C` 会走 `finally` 保存
`state.json` 并关掉 VM。

跑更长的 campaign：

```sh
python3 -u scripts/fuzz.py /tmp/fm-long --executions 200 --seed 1 \
  --min-calls 3 --max-calls 24 --variants-per-program 6 2>&1 | tee /tmp/fm-long.log
```

需要按墙钟时间跑（不设执行次数上限）：

```sh
RUN=results/fm-$(date +%Y%m%d-%H%M)
python3 -u scripts/fuzz.py "$RUN" --duration-seconds 10800 --seed 11 \
  --min-calls 10 --max-calls 20 --variants-per-program 6 --switch-after 6 \
  --confirm-findings 3 2>&1 | tee "$RUN.log"
```

沿用用户原 3 小时配置（seed 11、10–20 calls、6 次组合、切换阈值 6、种子 sweep、
每签名确认 3 次），仅增加 `--pair-audit-budget 1`；使用新目录运行：

```sh
RUN=results/fm-$(date +%Y%m%d-%H%M)
python3 -u scripts/fuzz.py "$RUN" --duration-seconds 10800 \
  --seed 11 --min-calls 10 --max-calls 20 \
  --variants-per-program 6 --switch-after 6 --sweep-seeds --confirm-findings 3 \
  --pair-audit-budget 1 2>&1 | tee "$RUN.log"
```

这是当前实现的运行示例，历史正式 campaign 的原命令与结果保持原样。

打开 quota 路径（会改变 base sha256，跑前先做 A/B）：

```sh
python3 -u scripts/fuzz.py "$RUN" --duration-seconds 10800 \
  --mount-options usrquota,grpquota --confirm-findings 3 2>&1 | tee "$RUN.log"
```

两个可独立验收的分析工具：

```sh
# 根因摘除规则在一个已完成 campaign 上的回放（不启 VM，纯离线）
python3 -I scripts/replay_dedup.py results/fm-ioctl-20261130-1230 --sweep 4,8,12,16

# 7 个"零 checks"模型的逐类归因（读 campaign + 内核源码核验分类）
python3 -I scripts/model_reach.py --run results/fm-ioctl-20261130-1230

# 用当前解析器重算一个已完成 campaign 的 defects/roots（不启 VM，约 4 分钟/1500 轮）
python3 -I scripts/reanalyze.py results/fm-20261202-1117 --e2fsck-classes
```

`report.json` 是用**当时**的解析器写下的。改了 e2fsck 类别或 model 别名之后，
同一份 round 产物的含义就变了，旧报告不能再和新轮次直接比。
`reanalyze.py` 复用 `analysis.analyze` 重放这些 round，并用
`executions.jsonl` 的最大 run id 排除 `--confirm-findings` 的重放轮
（2026-12-02 那轮 1660 个 round 里有 87 个是重放，不排除会多算成 410 findings）。
在解析器未改动的 campaign 上它必须**逐项复现**报告数字——
`tests/test-reanalyze.py` 就守着这一点（323 findings / 29 defects / 83 roots）。

测试：

```sh
python3 -I tests/test-ledger.py      # 记账、退休、扇出、switch_after 的单元测试
python3 -I tests/test-scheduler.py   # seed sweep 停车/恢复 + 每种子几何的调度测试
python3 -I tests/test-analysis.py    # e2fsck 分类、model 映射、resize 豁免
python3 -I tests/test-reanalyze.py   # 离线重算的边界与汇总（含一次真实 campaign 复现）
python3 -I tests/ab-ioctl-fd.py \
  --runtime /tmp/syz-runtime.before.h \
  --runtime /tmp/syz-runtime.after.h  # ioctl fd 修复的定向 A/B（启 VM）
```

`test-analysis.py` 在 `results/` 存在时会重新解析全部历史 e2fsck 输出，任何未分类
problem record 都会让测试失败；`test-scheduler.py` 不启 VM，用 fake guest 驱动
`Campaign.run_campaign`，断言每个种子都拿到 error variants 且生成程序在 parked
seed 之后才开始；`test-reanalyze.py` 的最后一个用例在 `results/fm-20261202-1117`
存在时会重跑全部 1573 个 round，断言重算结果与 `report.json` 完全一致（约 4 分钟）。

**磁盘**：完整的一轮 round 目录带 `trace.txt` / `joint.jsonl` / `checker/` /
`coverage/` / `dmesg.txt`，3 小时 campaign 约 5–7.6 GB（2026-12-02 那轮 7.6 GB）。
`/tmp` 若在 tmpfs 上会直接吃内存，写满之后 shell 连 `echo` 都会 `exit 1` 且无输出。
跑批之前先看 `df -h /tmp`，跑完删掉临时的 `/tmp/fm-*` 目录。历史轮次已按
“结果目录保留策略”压缩到约 200 MB/轮；完整证据只保留最新一轮。

给了 `--duration-seconds` 又没给 `--executions` 时，`--executions` 视为无限；
两者都给时以先到者为准。`Ctrl-C` 或时间到都会走 `finally` 保存 `state.json`。
`--confirm-findings N` 会在时间到**之后**再跑最多 `N × 缺陷签名数` 次重放，
所以实际墙钟会比 `--duration-seconds` 长一点；不需要就把这个参数去掉。

默认开启 `--cover-all-points` 时，一个 program 的主队列预算是
`cover_target + --variants-per-program`：前半段是单点扫描，后半段是证据双点的组合
机会；另加最多 `--pair-audit-budget` 次基线抽查。`--no-cover-all-points` 时主队列
总上限就是 `--variants-per-program`，抽查仍独立计数。退休、队列耗尽、停滞和
campaign 总预算都可能使实际执行少于这些上限。

什么时候停止主队列由 `--switch-after` 决定：扫描后连续这么多次变体没有新 error
coverage 就转入独立抽查阶段。**建议显式传**，因为不传时它默认跟随
`--variants-per-program`（`switch_after = --switch-after or max(3, variants_per_program)`），
于是 `--variants-per-program 16` 会让阈值也变成 16，大 program 可能连占
`15 次扫描 + 16 次组合 = 31` 次主队列执行，再加独立抽查。启动日志会注明这个值是不是默认来的：

```
switch_after=6 variants_per_program=6                        ← 显式传了
switch_after=16 (default, follows variants-per-program) ...  ← 没传
```

两者在主队列中的关系是"取先到者"：`switch_after` 管什么时候停止，
`cover_target + variants` 管最多能跑几次；都不占用或取消独立抽查预算。

campaign 启动时会先校验 `config/sites.json` / `config/injection.json` /
kernel 与 `build-binding.json` 的哈希一致，避免拿旧站点表跑新内核。

## 产物

```
results/<campaign>/
  base-image.txt             默认 base 镜像路径/sha256/verify_sha256/uuid/hash_seed
  base-<size>-<blocks>-<hash>-image.txt
                             每种子几何的 base 镜像证据（同格式，文件名带几何）
  base-images.json           本次 campaign 构建的全部 base 镜像（几何、sha256、来源种子）
  sites.json                 analyze_round 需要的站点映射（与 config/ 同哈希）
  executions.jsonl           每次执行一行（lane、计划大小、新信号、dir/fd repairs、
                             e2fsck、checker_finding、offline_finding、round_finding）
  state.json                 当前累计状态（语料、error pool、各 lane 统计、
                             base_images、pending_seeds/pending_programs）
  report.json                campaign 结束后的汇总（含 defects 去重、
                             untried_modelled/untried_unmodelled、cover_target）
  confirmation.json          仅 --confirm-findings 时生成：每个缺陷签名的重放结果
  corpus/seed-*.syz          生成器种子（不是执行产物，method=seed，不进覆盖准入）
  corpus/<id>.syz            被 lane I 准入的输入
  corpus/index.json          准入记录（run、new_pcs、new_edges、method）
  program-0007/
    program.syz / original.c / workload.c / workload / program.json
    round-0000/              空计划（lane I discovery）
    round-0001/ ...          每个 fault 变体
      plan.txt plan.json round-context.json
      trace.txt session.txt dmesg*.txt bucket stats
      target-{start,end,before,after}.json invariant-{before,after}.txt
      coverage/p.bin
      image.sha256 e2fsck.txt umount.txt seed-*.json
      chain-manifest.json joint.* feedback.json checker/
```

`round-context.json` 记录该轮实际使用的 `base_image` / `base_size_mb` /
`base_fs_blocks` / `base_features` / `prefill`，所以一个 campaign 里混用多种
镜像几何时，"这一轮是哪个镜像"仍然可查。

## 结果目录保留策略（2026-12-03）

`results/` 被 `.gitignore` 排除，磁盘压力全部落在宿主上。2026-12-03 审计后按
“完整 / 压缩 / 删除”三档处理，`results/` 从 39 GB 降到 7.4 GB：

| campaign | 处理 | 原因 |
|---|---|---|
| `fm-20261202-1117` | **完整保留**（仅去掉 guest qcow2 运行态） | `tests/test-reanalyze.py` 要重放全部 1573 轮；README 的正式结果 |
| `fm-hour-20261129-2017` | 压缩 | 183 findings 那轮，README 只引用统计数字 |
| `fm-20261130-0048` | 压缩 | 714 findings 那轮，README 只引用统计数字 |
| `fm-20261130-2125` | 压缩 | 未被任何文档按名引用；`.log` 是一次失败重启的 argparse 输出，不代表该轮 |
| `fm-20261201-1013` | 压缩 | 2026-12-01 的 3 小时轮，README 引用其统计数字 |
| `fm-ioctl-20261130-1230` | 压缩 | `replay_dedup.py` / `model_reach.py` 的示例 campaign |
| `fm-20261130-1103` | **已删除** | 没有 `report.json`，run 173 中断，是失败的开局 |

**压缩删掉**：`guest/`（qcow2 运行态）、`trace.txt`、`joint.jsonl`、`joint.csv`、
`dmesg*.txt`、`session.txt`、`target-*.json`、`cpu*-stats.txt`、
`chain-manifest.json`、`coverage/`、`checker/`、编译出的 `workload` 二进制。
**压缩保留**：`report.json` / `state.json` / `executions.jsonl` / `base-image.txt` /
`sites.json` / `corpus/`，以及每轮的 `feedback.json`、`plan.json`、`plan.txt`、
`round-context.json`、`invariant-{before,after}.txt`、`e2fsck.txt`、`umount.txt`、
`image.sha256`、`workload.txt`、seed 与 exit-code 记录。

压缩后的能力边界：

- `scripts/replay_dedup.py` 和 `scripts/model_reach.py` **仍然可用**，它们只读
  `feedback.json` / `plan.json` / `invariant-after.txt`（已在
  `fm-20261201-1013` 上复跑验证）；
- `scripts/reanalyze.py` 需要 `trace.txt` 等完整产物，**只能对
  `fm-20261202-1117` 运行**；
- `tests/test-analysis.py` 扫描 `results/*/program-*/*/e2fsck.txt`，压缩保留了
  这些文件，所以历史样本仍在；
- 需要某轮完整轨迹时，只能重跑该轮（`fuzz.py` 的镜像与 program 都可复现），
  不能用压缩目录重建。

三个实验的 `results/` 都清掉了 `guest/root.qcow2` 运行态（99 个，2.6 GB）；
它们是 VM 覆盖层，不是证据，删掉不影响任何 `report.json` / `repro-*` 记录。
父实验也做了同类清理（2026-12-03）：`ext4-counter-trace-fault-injection` 的 6 个
campaign 压缩为结论级证据、19 个重复 repro 变体和 2 个早期内核 `error-sites-*`
删除；`ext4-counter-trace` 删除两个 smoke 的派生 `events.jsonl`（可由 `trace.txt`
重建）。各自的保留清单见 `VALIDATION.md` 与 `IMPLEMENTATION-STATUS.md`。

`round-*` 与父实验布局一致，`efi_feedback.analyze_round` 与
`trace_lifecycle` 可原样复用；本实验只在外面加了一层 `scripts/analysis.py`。
上面是**本轮**的完整布局；历史轮次已按“结果目录保留策略”删去轨迹类大文件，
只保留报告与逐轮判定证据。

## 短测：两条车道都推进（2026-11-29）

```sh
python3 scripts/fuzz.py /tmp/final --executions 12 --seed 11 \
  --min-calls 3 --max-calls 10 --variants-per-program 5 --switch-after 3
```

摘录产物放在本机 `results/short-20261129/`（`results/` 与仓库其它实验一样被
`.gitignore` 排除）；完整 campaign 在宿主 `/tmp/fmc7`，含 trace、镜像副本和
每个 round 的全部证据。

| 指标 | 结果 |
| --- | --- |
| 执行 | 12/12 `complete=true`，`umount=plain_ok`，平均 5.4 s（5.2–5.8） |
| base 镜像 | `9e77fcb6…`，与前后两次 campaign 相同（`E2FSPROGS_FAKE_TIME` 生效） |
| Lane I | 5 个 program 全部有新 PC/edge 并进入语料 |
| 注入候选 | 2/5 个 program 产生（9 个和 17 个合资格错误点）；其余 3 个 `candidates=0` |
| Lane E | 7 次执行、7 次 `injected=1`，7 条计划进入 error pool |
| 累计 | 6236 PCs / 7313 edges；275 个 ErrPt、282 条 ErrSeq 视图 |
| 发现 | 2 次：`checker_finding=true` 且 `offline_finding=true`，`attribution=injection`，`before_snapshot_mismatches=0` |

### 一次被两种 oracle 同时确认的发现

`program-0004`（`dir_repairs=0`，即 syzkaller 自己打开了目录，没有用到执行侧重绑定）
在 `linkat`/`unlinkat` 窗口里注入两个 `ext4_mark_inode_dirty` 失败点：

```
round-0001  plan 4 588 1 …   588 = add_dirent_to_buf -> ext4_mark_inode_dirty
round-0002  plan 5 590 1 …   590 = __ext4_unlink     -> ext4_mark_inode_dirty
```

两轮都是干净卸载（`plain_ok`）、镜像逐字节来自 base、`before` 快照无差异，
随后：

- 运行期 checker：`after_snapshot_mismatches=2`，
  `model_directory_link_count_violations` 2 和 3；
- 离线 `e2fsck -fn`：`Inode 23 ref count is 1, should be 2` /
  `is 2, should be 1`，rc=4。

也就是说"这个变体把磁盘留成了不一致状态"是结构性成立的，不需要跨轮统计推断；
检查器模型和 e2fsck 两个独立 oracle 指向同一处 link count。剩下的是**定性**问题：
这到底是 ext4 错误处理路径的缺陷，还是这个注入点的失败契约（`allowed=true`、
`failure=-EIO`、无 cleanup）本身不安全——需要单独 triage，README 不预判结论。

### 短测暴露的两个事实

- 有 gate call 仍可能 `candidates=0`：`program-0001` 只有 `symlinkat` 这一条
  gate 路径，到达的 site 全是 `allowed=0`；`program-0002` 的 `linkat` 参数本身
  就失败（路径不存在）。调度器对空队列直接换下一个 program，不浪费变体预算，
  但每次 program 的发现执行都是成本。
- 计划命中是稳定的：7/7 次 `injected=1`，说明"同一 program + 同一张 pristine
  镜像"确实把 discovery 里记录的 `(site, occurrence, context)` 复现出来了。

## 2026-12-01 修复与验证

这一轮改了若干处，全部先复现、再按实测数据修，下面每条都给出证据和测试。

| 问题 | 修复 | 证据 |
|---|---|---|
| e2fsck 多类问题未分类 | 按"problem record + prompt"解析，类别表覆盖全部历史输出 | 2,446 个非零 round、3,223 条记录、0 条未分类；`free_blocks`/`block_bitmap`/`bitmap_checksum`/`extent_checksum` 各自成为独立缺陷 |
| seed sweep 丢弃前 13 个种子的计划队列 | 发现后停车到 `pending_programs`，sweep 结束后按发现顺序恢复 | 短测中 acl-mode 等 12 个种子都拿到 variants；`tests/test-scheduler.py` 固定 |
| `switch_after` 在扫描最后一条多计一次 | `note_variant_result()`：扫描最后一条记录后清零，不再自增 | 旧 3 小时日志 51 个 program 在 `N-1/N` 退出；`tests/test-ledger.py` 两个用例固定 |
| resize 种子需要独立镜像几何 | `syzgen/seeds/geometry.json` + 每几何一张 base 镜像 + 每 program 的 `base_image`/`prefill` | 短测构建 5 张镜像；group-add discovery 候选含 597、group-extend 含 593；`tests/test-scheduler.py` 覆盖 |
| `Illegal block` / `Too many illegal blocks` 未分类 | 新增 `illegal_block` / `invalid_inode` 类别，`IGNORED.` 也结束一条记录 | 3 小时 campaign 里 5 个 round 落 `unclassified`；group-add 报出 32770–32784，全部越界 |
| 确认重放把"没走到点"算成"未复现" | 记录 `plan_reached` 与每轮 `prefill` 状态；未到达的尝试记 `precondition_not_met` 并移出分母 | 2026-12-02 的 1/3 实际是 1/1 加 2 次 precondition 未满足 |

同轮还修了两个归因细节：

- `defect_summary` / `confirmation.json` 改用 `signature_key`（不含 `injected`），
  空签名不会再被拆成两个 defect；
- resize 程序的 `trajectory_snapshot_discontinuity` /
  `single_writer_unverified_episode` 在没有 finding、没有 `persistent_mismatch`
  或 `operation_exit_mismatch` 时记入 `checker_excused_blockers`，round 保持
  `complete=true`；带 finding 的 round 与真实撕裂更新仍判失败。

验证用的 40 次 campaign（`--sweep-seeds --variants-per-program 1
--no-cover-all-points`，seed 5）结果：

```
5 张 base 镜像：9e77fcb6(默认) 10f70ae7(32MiB) 6302cc84(ea_inode)
                55d4b2a7(192MiB/32768) 140351cf(128MiB/24576)
discovery：acl-mode -> model_acl_mode_consistency_violations=1
           group-add -> candidates 含 597
           group-extend -> candidates 含 593
findings=9 defects=5 roots=5 signatures=5 redundant=3
```

另有一轮同配置 campaign（修复 resize 豁免之前）得到
`findings=8 defects=5 roots=4`，差异来自两条 resize 种子的 round 当时被判
`complete=false`、其覆盖未进入记账；修复后这两条 round 不再被丢弃。
修复前后的 finding 数不可直接比较：归因变化会把原先折叠进空签名的记录拆成
多个有名字的缺陷。

### 3 小时正式 campaign（2026-12-02，`results/fm-20261202-1117`）

```sh
python3 -u scripts/fuzz.py results/fm-20261202-1117 --duration-seconds 10800 \
  --seed 11 --min-calls 10 --max-calls 20 \
  --variants-per-program 6 --switch-after 6 --sweep-seeds --confirm-findings 3
```

```
executions 1573（Lane I 67 / Lane E 1506）   墙钟 10805 s
findings 323   defects 29   roots 83   signatures 29   redundant 241
coverage 12340 PCs / 15641 edges            错误覆盖 1397 点 / 1574 序列
funnel 1397 reached -> 294 supported -> 213 gate_open -> 177 candidate -> 177 injected
untried 1564 modelled + 4387 unmodelled
confirmation 29 个签名里 28 个 3/3
```

新增站点第一次真正被注入（上一轮 593/597 全为 0）：

| 站点 | 候选事件 | 不同 round | 注入计划 |
|---|---|---|---|
| 593 `ext4_group_add_blocks` | 25 | 25 | 4 |
| 594 `__ext4_link` | 268 | 244 | 24 |
| 595 `ext4_punch_hole` | 34 | 34 | 1 |
| 596 `ext4_ext_shift_extents` | 233 | 233 | 3 |
| 597 `ext4_mb_add_groupinfo` | 26 | 26 | 4 |

三条新根因（`report.json` 里有 `first_run` 可查）：

- **R-ACL-MODE**（`failed_chmod_acl_update | acl_mode_consistency | -`，18 条 finding）
  第一次在 campaign 里以根因身份出现，且 run 1 的**空计划**执行就报了它；
- **resize group-extend**（`resize_group_extend_error_blocks_count;... | bitmap |
  block_bitmap`，site 593，first_run 336，只出现在 128 MiB/24576 几何上）；
- **group-add 越界块**（`i_blocks;illegal_block;invalid_inode`，site 597，
  first_run 311，块号 32770–32784 越过 `s_blocks_count=32768`）。

用当前解析器（含 `illegal_block`）重算，新站点各自的根因数：
593 → 1，594 → 4，595 → 0，596 → 0，597 → 1。**595/596 有注入但没有根因**——
它们被注入了 1 次和 3 次，只是那两个点上的故障没有留下 checker 或 e2fsck 能看见的
痕迹。这是结果，不是缺陷，但也不该被读成"punch hole / collapse range 已确认安全"。

#### 组合计划里有 64% 的点没走到，这不是缺陷

按计划大小拆分 1506 个注入 round：

| 计划 | round 数 | 有漏点的 round |
|---|---|---|
| 单点 | 1135 | **0（0%）** |
| 双点 | 371 | **239（64.4%）** |

漏掉的 232 次里，**220 次的模式是同一个 call 内「先 injected、后 not_reached」**：
两个注入点落在同一次 syscall 里，第一个故障改变控制流后，第二个出口本来就不再执行。
这是注入语义的必然结果，而不是 harness 不稳。因此：

- `report.json` 的 `funnel` 里 `candidate` → `injected` 的缺口包含这部分；
- `--confirm-findings` 的重放若命中这种情况，记 `precondition_not_met`
  并从 `reproduced/attempts` 的分母里剔除，不再显示成"未复现"。

`--sweep-seeds` 的预算代价是实测的：14 个种子中 12 个有候选，种子恢复阶段共消耗
472 次变体（单个种子 1–104），第一个生成程序 program-0014 的发现执行在 run 487；
全轮共 53 个生成程序。需要把预算偏向变异空间时用 `--no-cover-all-points`。

## 已知边界

- **`no-new-error-cov` 是覆盖计数器，不是执行结论**：日志里 `[E] ... -> no-new-error-cov`
  只表示这次的 `(site_id, context)` 组合已经被走过。2026-11-30 的 3 小时运行里
  95% 的 E 执行是它，但 714 条 finding 里有 682 条来自这些执行。所以看
  `report.json: lane_e_findings_without_new_cov`（每次"无新覆盖"执行平均产出多少
  finding），不要数日志里的这个词。同一份报告还给出
  `lane_e_findings_per_execution`。40 次验证里这两个数是 0.52 和 0.46。
- **`switch_after` 只可能在组合段生效**：扫描段最后一次执行现在会**在记录结果之后**
  清零 stagnation（`note_variant_result`），组合段长度正好是
  `--variants-per-program`。因此 `switch_after >= variants_per_program` 时该规则
  来不及触发，program 只会因 `budget` 或 `queue_empty` 退出——启动时的 warning 和
  `[sched]` 行的退出原因都按这个语义写。
  > 2026-12-01 修正：旧代码在 `variants == cover_target` 时先清零、紧接着又给这次
  > 扫描执行加 1，于是组合段从 `stagnant=1` 起算。3 小时日志里 51 个 program
  > 在 `N-1/N` 变体就 `stagnant` 退出（例如 11/12），与 warning 的"永远来不及
  > 触发"直接矛盾；按公式 `switch_after=6` 时第 6 次组合被无条件跳过。现在
  > `test-ledger.py` 固定了"扫描最后一条不计入组合 stagnation"这个性质。
- **吞吐**：每次执行包含一次 64 MiB `cp`、一次 mount/umount、一次 `e2fsck -fn`。
  换取的是状态隔离；比持久挂载实验慢，这是设计代价，不是实现缺陷。
- **umount**：程序若在已删除 inode 上留下 fd，plain `umount` 会返回 EBUSY。
  这时脚本退到 `umount -l` 并写进 `umount.txt`，该轮在分析里标为
  `mount_not_torn_down_cleanly`（`complete=false`，不参与语料准入）。
- **`utimensat` 不在集合里**：它的时间参数经过 syzkaller 的 `time_usec/itimerval`
  伪类型，会强制把 `getitimer/getrusage/getsockopt` 拉进每个 program。取舍写在
  `config/syscalls.json` 的 notes 里；inode 属性更新由 `fchmodat/fchownat/fchmod/fchown` 覆盖。
- **加新站点后必须确认 `EFI_SITES`**：`ext4_efi_before()` 的第一行是
  `site >= EFI_SITES → goto out`，而 `EFI_SITES` 原先在
  `instrumentation/efi.c` 里硬编码。2026-12-01 加 site 593-597 时，插桩在源码里、
  编译通过、binding 匹配，运行时却一条 trace 都不产生——全部被这个常量静默丢弃
  （592 能工作只是因为 592 < 593）。现在模板用 `@EFI_SITES@` 占位符，
  `configure-injection.py` 从 `sites.json` 的 max site_id + 1 填充。
  **新增站点后先 `probe-site.py` 确认 entered > 0**，不要相信"SHA 匹配就是生效了"。
- **种子必须被"原样"跑过一次，并且它的计划队列不能被丢掉**：`--sweep-seeds` 在
  第一个生成程序之前，把 `syzgen/seeds/*.syz` 逐个用 `-exact` 编译执行一遍。不加
  这个开关时，种子**只**作为变异父本存在，而生成器会改写它的调用——一个为特定
  站点写的种子可能永远跑不到那个站点。2026-12-01 第一轮 40 次 campaign 里
  593-597 全部 0 候选，就是这个原因；加 `--sweep-seeds` 后 14 个种子全部执行，
  `__ext4_link`（594）立刻进入候选池并被注入。
  > 2026-12-01 修正：旧循环每发现一个种子就把 `current` 换成下一个，前 13 个
  > 种子的 `queue` 直接被丢弃，只有最后一个（shared-contention）能跑变体；
  > collapse-range 的 98 个候选里 site 596 那一个因此从未被注入。现在每个种子
  > 发现后**停车**到 `pending_programs`，14 个种子全部发现完后按发现顺序恢复，
  > 每个种子跑完自己的单点扫描（`cover_target`）再加
  > `--variants-per-program` 次组合——种子多时这会占掉可观的执行预算，
  > 但"为某个站点写的种子能测到那个站点"正是这个开关的目的。
  > `test-scheduler.py` 用 fake guest 固定了"两个种子都拿到 variants、
  > 生成程序在它们之后才开始"。
- **`-exact` 失败必须报错，不能 fallback**：生成器在 `-mutate` 失败时会静默换成
  随机程序（对 campaign 是合理的，对种子验收是灾难）。现在向 stderr 打印原因，
  `program.generate_exact()` 遇到 fallback 直接抛异常。
- **空参数不能塌陷**：`round.sh` 的位置参数里 `--mount-options` 为空时，若不写成
  `""`，后面的 `--prefill` 会左移一位，`mount -o 0` 失败并报
  "wrong fs type, bad option"——镜像本身完全正常。这个 bug 让 2026-12-01 的
  campaign 连续启动失败两次。
- **新站点的验收方式**：`tests/probe-site.py --syz <seed> --site <id>` 跑一次，
  看 `entered/eligible/allowed/injected` 四层。2026-12-01 用它对 593-596 逐个确认：
  全部 `entered ≥ 2`、`allowed ≥ 2`。597（group add）插桩已在 `resize.c` 里；
  它的种子要求 192 MiB 设备/32768 blocks，现在由 `geometry.json` 在
  `--sweep-seeds` 时自动提供，短测里 discovery 候选已经包含 597。
- **occurrence 是执行期属性**：同一代码路径在不同执行里 occurrence 可能变化。
  所以 Lane E 的主指标用 `(site_id, context)`，而计划身份仍用四元组。
- **checker 盲区**：注入一旦让 ext4 进入 `EXT4_ERROR_FS`，`counter_snapshot` 会
  返回 `invalid(concurrent_or_unhealthy)`，之后只能靠 `invariant_summary` 的
  模型计数增量；这与父实验一致，`feedback.json` 里以 `snapshot_blind` 标注。
- **单 VM、单 program/次**：没有多 VM 并行，也没有接 `syz-manager` 的 `corpus.db`。
  语料完全由本实验自己的两条车道维护。
- **gate 是必要条件，不是充分条件**：gate call 决定"这个 program 值不值得注入"，
  但同一次调用里是否真有 `allowed=1` 的 site 跟在 formula 之后仍取决于路径与参数。
- **7 个"零 checks"模型里只有 1 个是配置问题**：`scripts/model_reach.py` 逐个归因，
  结论分三类，混在一起就会去修修不了的东西。
  - 违反计数器（`checks` 与 `violations` 成对自增，`checks=0` 就是"从未违反"，是
    健康状态）：`ea_references`、`xattr_block_refs`、`xattr_update_atomicity`。
    这 3 个不该修。
  - 插桩缺口（失败分支上没有 `ext4_efi` 站点，注入够不着）：`acl_mode_consistency`
    （`posix_acl_chmod` 没有站点）、`inline_dir_conversion`。
  - 生成器限制：`fileattr_atomicity` 需要 `FS_IOC_FSSETXATTR`，而 `fsxattr` 的末字
    段是 `array[const[0,int8],8]`，本仓库 fork 的 syzlang 解析器写不出来，40 个生成
    程序里 0 次出现；`FS_IOC_SETFLAGS` 走同一个回调但 `fsx_projid` 恒为 0，
    `ext4_ioctl_setproject(0)` 直接成功，探针仍不触发。
  - 唯一真·配置问题已修：`orphan_file_entries`，因为默认镜像用 `-O ^orphan_file`
    把模型自己的前置条件关掉了（自相矛盾），`--features orphan` 后 0 → 128。
- **`quota` 解锁的是点数，不是事件数**：quota 占 2026-11-30 拦截事件数的 51%，
  但去重后只对应 30 个 `(site, context)`——高频被挡、低频解锁。做预期时用点数。
- **ioctl 的 fd 修复只补悬空 fd**：`ct_repair_fd` 对 `ioctl$*` 保留任何活着的描述符
  （`FITRIM` 要目录、`FS_IOC_*` 要文件），只在 `fcntl(F_GETFD)` 失败时换成稳定文件
  fd。2026-11-30 那轮 625/1,275（49%）ioctl 死于 `EBADF`，其中 575（92%）的 fd 来自
  失败 `openat` 的返回值，正是这条修复覆盖的情况。
- **`EBADF` 不全是 harness 造成的**：`EXT4_IOC_SWAP_BOOT` 在 `!FMODE_WRITE` 时由
  ext4 自己返回 `-EBADF`（`fs/ext4/ioctl.c:1443`）。测 ioctl 可达性时要把
  `tests/ab-ioctl-fd.py` 的定向对照和这个自返回区分开，否则会把后者当成 fd 修复
  没生效。
  3 小时运行的 545 个 program 里 286 个（52%）候选为 0；按 gate 调用是否返回 0 拆分，
  **gate 成功时 100% 有候选（134/134），失败时只有 30%（125/411）**。其中 230 个是
  所有 gate 调用都失败（`errno` 多为 `17/9/22`：名字已存在、EBADF、EINVAL），
  另外 56 个虽然有 formula 但 eligible 的只有 `allowed=0` 的站点（如 37/38）。
  现在只有"有覆盖 **且** 有候选点"的 program 才进入变异语料；旧准入只看覆盖，
  让 118 个永远产不出变体的 program 混进了 corpus（占 254 个 admitted 的 46%）。
- **`e2fsck` 与 checker 是两个 oracle**：`e2fsck -fn` 非 0 会进入 finding
  （`fresh_mount.e2fsck`、`checker_finding=true`），但它是离线证据，与运行期
  `counter_snapshot`/`invariant_summary` 的结论分开记录；两者一致时才算是
  "两种 oracle 同时确认"（短测里的 link count 就是这种情况）。注入导致的
  `rc≠0` 仍需 triage：可能是 ext4 错误处理缺陷，也可能是该注入点的失败契约不安全。
- **e2fsck 解析覆盖**：`analysis.py` 现在按"问题记录"解析，而不是按正则找单行。
  e2fsck 的一个问题是一行或多行正文加一个 prompt（`Fix? no` / `Clear? no` /
  `Connect to ...? no` / `IGNORED.`），有的问题把 prompt 写在同一行
  （`Inode 23 ref count ... Fix? no`），有的动作行（`Marking / to be rebuilt.`）
  属于上一条问题。旧实现把任何以 `? no` 结尾的行都当成 prompt，于是
  `Entry ... Clear? no`、`Inode ... Fix? no` 这类**问题行本身**被丢掉；
  只匹配 `ref count|should be|corrupt|superblock|bitmap` 又漏掉
  `Unattached inode`（44 条）和 `Entry ... has deleted/unused inode`（22 条）
  之外的新格式。现在的类别来自全部历史输出的盘点（2026-12-01 的 2,446 个非零
  round，3,223 条 problem record，**0 条未分类**）：

  | 类别 | 来源 |
  |---|---|
  | `ref_count` | `Inode N ref count is N, should be N` |
  | `unattached_inode` | `Unattached inode N` |
  | `deleted_inode` | `Entry ... has deleted/unused inode N` |
  | `filetype` | `Entry ... has an incorrect filetype` |
  | `block_bitmap` / `inode_bitmap` | `Block/Inode bitmap differences: ...` |
  | `bitmap_checksum` | `Block bitmap differences: Group N block bitmap does not match checksum` |
  | `free_blocks` | `Free blocks count wrong ...` |
  | `extent_checksum` | `Inode N extent block passes checks, but checksum does not match extent` |
  | `i_blocks` | `Inode N, i_blocks is N, should be N` |
  | `illegal_block` | `Illegal block #N (M) in inode N` / `Inode N has illegal block(s)`；M ≥ `s_blocks_count` 即 resize 越界 |
  | `invalid_inode` | `Too many illegal blocks in inode N`（e2fsck 列满十条后的收尾询问） |
  | `dtime` | `Deleted inode N has zero dtime` |
  | `dotdot` | `'..' in ... is ..., should be ...` |
  | `dir_link` | `Entry ... is a link to directory ...` |
  | `duplicate_entry` / `nonunique_name` | `Duplicate entry ...` / `has a non-unique filename` |
  | `dirent` | 其余 `Entry ...` 目录项问题 |
  | `corrupt` / `unclean` | 保留的兜底类别 |

  未识别的记录会以 `unclassified` 进入签名并保留原文，不会再落进空签名桶。
  `tests/test-analysis.py` 会重新解析 `results/` 下的全部历史输出，新增一种
  e2fsck 消息而没加类别时测试直接失败。

  `IGNORED.` 也结束一条记录。e2fsck 对每个非法块打印一行
  （`Illegal block #2060 (32770) in inode 7.  IGNORED.`），按空行切分会把上百行
  合并成一条，类别集合也就不再说明有多少块越界。2026-12-02 的 group-add 种子上
  正是这个形状：`32770`–`32784` 全部 ≥ `s_blocks_count=32768`，是「resize 元数据
  越过尚未发布的容量」的直接证据。
- **缺陷签名读两条通道**：checker 的 model 既可能出现在 dmesg
  （`model=... source=...`），也可能只出现在 `invariant_summary` 的计数器名里
  （快照扫描报 `snapshot violations=N` 时不带 model 名）。只读 dmesg 会让
  "checker 单独发现的缺陷"丢掉 model 归因。
  > 2026-12-01 修正：`source=` 现在是可选字段（部分 model 打印
  > `model=... ino=... expected=... actual=...`，旧正则要求两个字段）；计数器映射
  > 从 9 条手写正则改成"内核有哪个 `model_<name>_violations` 就保留哪个"的通用
  > 映射，只用手写别名把 `inode_bitmap|block_bitmap → bitmap`、`xattr_* → xattr`
  > 等合并成原来的家族；dmesg 里的 model 名也走同一张别名表。
- **一个 program 的计划空间远大于变体预算**：`cover_target` 为单点扫描预留预算，
  仍受退休和 campaign 总预算约束。历史上 21 个候选点的 program 有 223 个二元
  组合没试过。当前只生成有后继轨迹证据的双点，另对被排除的基线后继对做有限抽查。
  `report.json` 的 `untried_modelled` / `untried_unmodelled` 统计主队列中剩余计划，
  不代表全部未探索候选对，也不包括独立抽查队列；不能据此推断组合覆盖完整。
- **`trajectory_snapshot_discontinuity` 不是 harness 失败**：注入把文件系统停在
  一次更新的中间，区间两端的快照本来就该不一致，跨区间的 episode 也无法验证。
  只要同一轮还有 `confirmed_mismatch` / `object_postcondition_or_relation_mismatch` /
  `unrecovered_final_gap`，这两个 blocker 就是缺陷的**必然结果**，记入
  `checker_excused_blockers` 而不是 `issues`。3 小时运行里 56 条 `complete=false`
  全是这一组合，每条都同时带着不变量违反和 e2fsck 问题——按 harness 失败丢掉，
  等于把已经找到的缺陷连同它的覆盖一起扔了。没有缺陷 blocker 解释时，这两条仍然
  判定该轮不可用。
- **finding 数是执行数，不是缺陷数**：183 条 finding 只有 24 个签名。看
  `defects` 而不是 `findings`，用 `--confirm-findings` 判断能否复现。

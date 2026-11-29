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
| syscall 集 | 21 个 | 48 个（见 `config/syscalls.json`，7 组） |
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

1. 新 program 先做一次**空计划发现执行**（lane I）：拿到 KCOV 特征集、合资格错误点、
   以及该 program 可达的错误点列表；
2. 对这个 program 连续做**错误变体**（lane E），每次取计划队列里的一个单点计划，
   出现新 error coverage / 新错误序列就把新翻转出来的计划加入队列；
3. 连续 `N` 次变体没有新 error coverage，就停止这个 program 的错误变异，回到第 1 步做输入变异。
   `N = max(3, budget/10)`，可用 `--switch-after` 覆盖；
4. 每个 program 最多跑 `--variants-per-program` 个变体。

计划队列的排序：`(site_id, context)` 尚未被覆盖的候选排在前面，
已被覆盖的排在后面——这是"先提升 error coverage"的直接实现。发现执行已经把自己
到达的错误点登记为已覆盖，所以初始队列里所有候选都算"已覆盖"（顺序退化为计划
字典序）；这条排序真正生效是在注入执行又走到**新**错误点、队列扩展出组合计划之后。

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
- 种子语料：`syzgen/seeds/{namespace,shared-contention,file-state}.syz` 同时用于
  三处——嵌入二进制后作为 `BuildChoiceTable(seeds, usable)` 的先验（syzkaller
  自己就是这样用 seed corpus 偏置生成的）、campaign 启动时复制进 `corpus/`
  （`method: "seed"`，不计入覆盖准入）、以及 mutation 的初始父本。它们逐行对应
  `guest-round.sh` 在每张新镜像上重建的种子树路径，所以不依赖持久挂载状态。
- 元数据只记录真实来源：`fresh_generate` / `parent_retained` / `mutation`，
  外加 `parent.sha256`、`splice_corpus_size`、`allowlist_sha256`、
  `seed_corpus_size`、`has_gate_call`。

### syscall 集（21 → 48）

按"是否只能落在挂载点内"筛选：`fd_dir` 资源及其派生的 `fd`，或者相对 cwd 的路径。

| 组 | 内容 |
| --- | --- |
| producer | `openat$dir`, `openat` |
| namespace | `mkdirat`, `unlinkat`, `rmdir`, `renameat2`, `linkat`, `symlinkat`, `mknodat` |
| metadata | `statx`, `fchmodat`, `fchownat`, `faccessat2`, `readlinkat`, `getdents64`, `name_to_handle_at` |
| data | `close`, `read`, `write`, `pread64`, `pwrite64`, `lseek`, `ftruncate`, `fallocate`, `fsync`, `fdatasync`, `sync_file_range`, `copy_file_range`, `sendfile`, `fadvise64`, `flock` |
| inode | `fchmod`, `fchown`, `fstat` |
| xattr | `setxattr`, `getxattr`, `listxattr`, `removexattr`, `fsetxattr`, `fgetxattr`, `flistxattr`, `fremovexattr` |
| ioctl | `FS_IOC_GETFLAGS`, `FS_IOC_SETFLAGS`, `FS_IOC_FIEMAP`, `FS_IOC_SETVERSION`, `FS_IOC_FSSETXATTR`, `FITRIM` |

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
python3 -u scripts/fuzz.py /tmp/fm-hour --duration-seconds 3600 --seed 1 \
  --min-calls 10 --max-calls 20 --variants-per-program 6 2>&1 | tee /tmp/fm-hour.log
```

给了 `--duration-seconds` 又没给 `--executions` 时，`--executions` 视为无限；
两者都给时以先到者为准。`Ctrl-C` 或时间到都会走 `finally` 保存 `state.json`。

campaign 启动时会先校验 `config/sites.json` / `config/injection.json` /
kernel 与 `build-binding.json` 的哈希一致，避免拿旧站点表跑新内核。

## 产物

```
results/<campaign>/
  base-image.txt             base 镜像路径/sha256/verify_sha256/uuid/hash_seed
  sites.json                 analyze_round 需要的站点映射（与 config/ 同哈希）
  executions.jsonl           每次执行一行（lane、计划大小、新信号、dir/fd repairs、
                             e2fsck、checker_finding、offline_finding、round_finding）
  state.json                 当前累计状态（语料、error pool、各 lane 统计）
  report.json                campaign 结束后的汇总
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

`round-*` 与父实验布局一致，`efi_feedback.analyze_round` 与
`trace_lifecycle` 可原样复用；本实验只在外面加了一层 `scripts/analysis.py`。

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

## 已知边界

- **吞吐**：每次执行包含一次 64 MiB `cp`、一次 mount/umount、一次 `e2fsck -fn`。
  换取的是状态隔离；比持久挂载实验慢，这是设计代价，不是实现缺陷。
- **umount**：程序若在已删除 inode 上留下 fd，plain `umount` 会返回 EBUSY。
  这时脚本退到 `umount -l` 并写进 `umount.txt`，该轮在分析里标为
  `mount_not_torn_down_cleanly`（`complete=false`，不参与语料准入）。
- **`utimensat` 不在集合里**：它的时间参数经过 syzkaller 的 `time_usec/itimerval`
  伪类型，会强制把 `getitimer/getrusage/getsockopt` 拉进每个 program。取舍写在
  `config/syscalls.json` 的 notes 里；inode 属性更新由 `fchmodat/fchownat/fchmod/fchown` 覆盖。
- **occurrence 是执行期属性**：同一代码路径在不同执行里 occurrence 可能变化。
  所以 Lane E 的主指标用 `(site_id, context)`，而计划身份仍用四元组。
- **checker 盲区**：注入一旦让 ext4 进入 `EXT4_ERROR_FS`，`counter_snapshot` 会
  返回 `invalid(concurrent_or_unhealthy)`，之后只能靠 `invariant_summary` 的
  模型计数增量；这与父实验一致，`feedback.json` 里以 `snapshot_blind` 标注。
- **单 VM、单 program/次**：没有多 VM 并行，也没有接 `syz-manager` 的 `corpus.db`。
  语料完全由本实验自己的两条车道维护。
- **gate 是必要条件，不是充分条件**：gate call 决定"这个 program 值不值得注入"，
  但同一次调用里是否真有 `allowed=1` 的 site 跟在 formula 之后仍取决于路径与参数。
  短测里 3/5 个 program 的候选为 0，调度器会直接换下一个 program；长 campaign 里
  这部分开销体现为发现执行的比例，不体现为错误变体。
- **`e2fsck` 与 checker 是两个 oracle**：`e2fsck -fn` 非 0 会进入 finding
  （`fresh_mount.e2fsck`、`checker_finding=true`），但它是离线证据，与运行期
  `counter_snapshot`/`invariant_summary` 的结论分开记录；两者一致时才算是
  "两种 oracle 同时确认"（短测里的 link count 就是这种情况）。注入导致的
  `rc≠0` 仍需 triage：可能是 ext4 错误处理缺陷，也可能是该注入点的失败契约不安全。

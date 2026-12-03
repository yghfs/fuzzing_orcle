# 联合实验验证记录

以下记录 2026-11-25 至 28 日的观测层、公式门控故障注入与注入保真度验证结论。
`results/` 不随仓库保存，2026-12-03 按“结论级证据”清理后保留：

- 仍保留在 `results/` 的 6 个 campaign（`campaign-sqb1tzw4`、`_e95bv3h`、
  `z3_lb7p_`、`75ta0k36`、`_mfvge7u`、`6ucu4hug`；本文多处统计来自它们）：
  目录内含 `report.json`、`offline.json`、构建绑定、program 输入/导出源，以及每轮
  `feedback.json` / `plan.json` / `round-state.json` / `dmesg*.txt`；删除了
  `trace.txt`、`joint.*`、`session.txt`、`checker/`、`coverage/`、`target-*.json`
  （约 4.2 GB）。
- `FINAL-REPRO-MAP.md`，以及复现证据：地图按名引用的 6 个 `repro-*` 目录，
  加上按“case × carrier × site × 结果签名”去重后每个不同结论的代表，共保留
  24 个 `repro-*`；最终内核快照 `error-sites-jy3rkeze/` 保留完整。
- 未引用的重复 repro 变体（19 个）与两个早期内核的 `error-sites-*` 快照已删除。

下列历史统计保留为文字记录；需要原始 trace 时只能按同一输入重跑（见 README 的
`--program-dir`），压缩目录不能重建缺失的轨迹。当前功能说明见 [README](README.md)。

## 静态与构建核验

- 输入为 [realistic_review.csv](../../realistic_review.csv)，SHA256 为
  `264492c210b4879d43eeaa54fd53df03d6a7c6b7c84844cd563b5691a534179d`。
- 269 条 `realistic=1` 记录全部映射并插桩，保留原始 ID；267 个源码位置、31 个文件、
  28 个翻译单元。322 条 `realistic=0` 记录不生成探针 ID。
- [逐点映射](sites.csv)、[完整清单](sites.json) 和
  [补丁](patches/0001-reviewed-error-site-trace.patch) 的确定性再生成与补丁重放通过。
- 表达式类型、单次求值、短路、嵌套、共享头文件范围，以及并发 invocation 配对和
  缺失事件处理共 7 项测试通过。
- GCC 14 完整构建 Linux 6.12.1 `bzImage` 通过，开启 counter-trace、错误点追踪和 KASAN。
  构建记录有一条 objtool 对 `cpuset_write_resmask()` 的控制流告警；本轮 VM 未出现内核运行诊断。
- 原 counter-trace 开发树的源码审计通过；新实验在独立开发树、构建目录中实施。

## QEMU 实测

历史运行目录标识：`error-sites-KPhWJPt4`（目录已清理）。
机器使用 TCG、2 vCPU、2 GiB 内存和根盘 overlay。
普通数据盘为默认 256 字节 inode，inline_data 数据盘为 512 字节 inode；均关闭 orphan_file。

| 文件系统与采集阶段 | 不同 site_id | enter 数 | return 数 | 配对 |
| --- | ---: | ---: | ---: | --- |
| 普通 ext4，mount 进程 | 54 | 120 | 120 | 完整 |
| 普通 ext4，工作负载进程 | 59 | 1,145 | 1,145 | 完整 |
| inline_data，mount 进程 | 52 | 118 | 118 | 完整 |
| inline_data，工作负载进程 | 62 | 1,112 | 1,112 | 完整 |

这些计数按采集阶段和任务过滤条件统计，不能相加当成独立覆盖点总数，也不代表全部
269 条记录都在短测中执行过。debugfs 的累计计数还包括根盘、checker 等其他 ext4 调用。

验证的行为：

- inline 目录/小文件增长命中 `175` 及共享头文件内的 `176`，观察到实际嵌套顺序。
- 使用非法用户指针的 GETFSMAP 命中 `285`，`copy_from_user` 实际返回 192，用户态得到 EFAULT。
- 禁用探针后再运行负载，hits/returns 保持不变，未产生错误点事件。
- 每 CPU trace stats 的 overrun、commit overrun、dropped events 均为 0。
- 普通、inline_data 数据盘的负载前后稳定快照全部有效，namespace 和 relations 有效，mismatch 为 0。
- guest 无 BUG、KASAN、Oops、WARNING 或循环锁诊断；关机后两块数据盘 `e2fsck -fn` 均返回 0。

实际捕获的嵌套事件（省略任务与时间戳前缀）：

```text
site_id=175 invocation=4622 phase=enter result=0 kind=pending
site_id=176 invocation=4623 phase=enter result=0 kind=pending
site_id=176 invocation=4623 phase=return result=1 kind=pointer
site_id=175 invocation=4622 phase=return result=1 kind=pointer
```

上述原始证据、负载源码、guest 脚本、镜像、配置和构建绑定已随历史结果目录清理；
本验证记录保留该轮结论，迁移到其他机器时需要重新运行。

本轮内核镜像 SHA256：
`fdde4a4ae1ec3c02715516e75a7d932b20e3b4ee95bcc7037f0f1ec8cc9052da`。

## 观测层当时的边界

这次验证证明静态记录与实际执行事件可以关联，且检查链能够一起运行。
该历史运行没有替换函数返回值；故障注入及反馈由后面的 `0002` 层和程序级执行器增加。
宏包装范围、设备归属和调用栈采集的具体约定见 [追踪说明](ERROR-SITE-TRACING.md)。

## 程序级故障注入：2026-11-25 至 26 日

实现入口为 [run-campaign.py](scripts/run-campaign.py)。269 条记录都有显式策略，
233 条支持合成接口失败，36 条状态相关记录只观测（`buffer_uptodate` 由
`clear_buffer_uptodate()` 做对象状态注入后纳入可注入集合）。新增的 13 项测试通过，覆盖：
公式先后顺序、跨 syscall 保留与程序重置、其他设备/observer 排除、计划与实际计数核对、
动态新点、三点全部八种组合、组合调度、参数单次求值与 cleanup、syscall 前紧邻 arm，
以及实际生成的 usercopy 包装在整段失败时的返回值、目标清零和大小检查失败时不写的契约。
原有 7 项观测测试、补丁确定性重放及原 checker 开发树源码审计也通过。

以下均为历史真实 QEMU TCG 运行，数据盘在各自 campaign 内持续挂载。每项结果的状态为 complete，
所有轮次原生 syscall、会话/trace 核对、checker、稳定快照及最终 `e2fsck -fn` 通过。
每轮 trace 丢失统计为 0，无新增 BUG/KASAN/Oops/WARNING/循环锁诊断。

| 场景 | 程序 | 轮次（含基线） | 实际注入次数 | blocked | not_reached |
| --- | ---: | ---: | ---: | ---: | ---: |
| 普通 ext4，确定性门控/组合回归（`campaign-ff8vg64a`） | 2 | 9 | 9 | 1 | 1 |
| 普通 ext4，syzkaller 生成及变异（`campaign-sp3_lmf0`） | 2 | 10 | 2 | 6 | 2 |
| inline_data，syzkaller 生成及变异（`campaign-56rexfo2`） | 2 | 10 | 0 | 6 | 2 |
| inline_data，确定性门控/组合回归（`campaign-nezvh5ly`） | 2 | 9 | 9 | 1 | 1 |
| 保存的 syzkaller 输入重新探索（`campaign-ss2xku5z`） | 1 | 3 | 1 | 2 | 0 |
| 补齐 Kconfig 依赖后的普通回归（`campaign-uajaquk5`） | 2 | 9 | 9 | 1 | 1 |
| 补齐 Kconfig 依赖后的 inline 保存输入（`campaign-eu0n70yu`） | 1 | 3 | 1 | 2 | 0 |
| 修正 usercopy 失败契约后的最终普通回归（`campaign-0ag3crq7`） | 2 | 9 | 9 | 1 | 1 |

合计 62 轮、40 次实际注入。每个 campaign 内 boot ID 和 counter epoch 均保持唯一，
程序前的稳定状态出现不同取值，确认并未在变体之间恢复成同一文件系统状态。
此表不表示穷尽故障空间；inline_data 的 syzkaller 短测没有实际注入，不能把其计划数算为成功。
实际注入覆盖的不同 site_id 为 `5/46/69/147/154/514`，远少于静态支持的 215 条。

syzkaller 场景不是 C fixture：首个输入的生成方法是 ResourceSeedMutate，后续输入是
ResourceMutate，调用来源、真实类型变异及未回退的元数据见各 `program.json`。
普通 ext4 使用 seed 1/2、16 calls、每程序最多 4 次重放；inline_data 使用 seed 23/24、
20 calls、file-state 模板及同样的重放预算。保存输入场景重新导出普通场景的 program-0000，
重新采集当前启动的上下文，没有复用旧启动的栈指纹。

上述确定性回归的 `regression_passed=true`。正常程序先打开公式门控，后续无公式的
open/close 程序仍然 `formulas=0`、候选为 0、实际注入为 0；故意提供的真实早期点记为 blocked，
额外出现次数的计划记为 not_reached。多个变体实际同时命中两个故障。

inline_data 历史联合轨迹提供一个与目标一致的实测例子（call 从 0 开始；原始 CSV 已清理）：

```text
order=9   call=1  formula INODE.ALLOC.BITMAP / R-IDELTA
order=27  call=1  site=5   posix_acl_create  eligible=1 injected=1 -> -ENOMEM
order=57  call=3  site=147 new_inode         eligible=1 injected=1 -> NULL
```

同程序中第 2 个 syscall 打开门控，第 4 个 syscall 在自己的首个公式之前仍可注入；
下一程序重新清零。完整计划及内核实际状态见同轮 `plan.json`、`session.txt`，
缺陷判断见 `checker/report.json`，不能只看 errno。

## 最终构建与回归绑定

最后一轮修正了 11 条 `copy_from_user` 策略：整段失败返回请求长度，在
`check_copy_size` 通过后清零目标缓冲区，检查不通过时不写。生成补丁的源码变化仅在
`fs/ext4/ioctl.c`。C 语义测试使用实际策略生成的包装表达式，核对原复制调用被跳过、
有效缓冲区清零、大小检查失败不写、无注入时正常复制和零长度不注入。
这些 usercopy 注入分支通过 C 测试及内核编译验证；上述 QEMU campaign 的实际注入点
仍为前述 6 个 site_id，没有将编译或计划计入动态注入覆盖。

最终历史普通回归（`campaign-0ag3crq7`）为
`status=complete`、`regression_passed=true`，9 轮 checker、稳定快照和原生边界核对
全部通过；18 份每 CPU trace stats 的丢失计数全部为 0，无新增内核诊断，离线检查 `e2fsck_exit=0`。
其历史联合轨迹也包含上例的公式 → site 5 → 跨 syscall 的 site 147 双故障顺序；原始报告与 CSV 已清理。

该历史运行的构建绑定如下；恢复官方源码基线后的构建与运行记录见本文末尾，
不能用这组历史哈希代表当前内核：

| 产物 | SHA256 |
| --- | --- |
| bzImage | `be353ebd4d6695dd6e3d1bde42f0c125040880d30c2b2030490d375cb0e6f844` |
| injection.json | `825606b96ed347655cce9d9b6bf479bdecad3d2f8e5e08771c99678dd25ffdd6` |
| 0002 注入补丁 | `05e3c4d9a7098ab94e6fe2d0c0a32484a1f41044455f5d5901774ed9188248fb` |
| .config | `12b023e1f31c207c854e912785cadf70a5dc87121339379ce6329983a1260270` |

构建日志位于 `build/efi-usercopy-build.log`，最终运行日志位于
`build/efi-usercopy-final-regression.log`。原始 CSV 的 SHA256 未变化。

## 联合内核的旧观测接口兼容性

历史运行 `error-sites-L0rbCBNS` 使用带故障层的内核，
再次运行原有观测 smoke 并通过。普通 ext4 工作负载覆盖 59 个 site、1,145 对事件，
inline_data 覆盖 62 个 site、1,112 对事件；嵌套 175/176、自然 usercopy 失败、
关闭探针计数不变、稳定快照及两块数据盘的离线 fsck 均通过。

历史运行的原始事件、输入导出、checker 报告和镜像已清理；构建/配置/策略绑定的校验值仍记录于上文。
修复种子文件被改名后的重放失败后，使用旧 `program-0010` 导出做了额外 QEMU 回归：
在 guest 中先将备用文件改名，使原路径缺失，再连续执行 3 次；每轮退出码均为 0、
EFI session 和 checker 均完整通过，前后 `dev:ino` 一致，最终 `e2fsck -fn` 返回 0。
修复实现由 holder 在程序的全部变体期间持有文件 inode，并通过 `/proc/<pid>/fd/9` 引用，
不依赖可被 syscall 改名或删除的原路径。收尾时 `progress.json` 也更新为最终状态。
上述新回归的临时输出已一并清理。当前单 worker、栈指纹和未启用路径的边界见
[故障注入说明](FAULT-INJECTION.md)。

## 长时间 campaign 的 guest 临时空间回收

2026-11-26 的六小时运行在 2,721 秒时停止。前 173 轮均完成；第 174 轮 workload 本身退出码为 0，
但 guest 在保存 trace/CPU 统计时报告 `No space left on device`，造成本轮证据不完整，随后分析阶段因缺少文件
抛出 `FileNotFoundError`。根因是每轮结果复制到 host 后，guest `/tmp/efi/r*` 目录没有删除，
trace 持续占满了 guest 根盘；不是 ext4 checker 报告的文件系统缺陷。

执行器现在每轮复制完 host 结果后删除对应 guest 临时目录；若清理失败会中止并报告，避免继续累积。
失败路径会尽力清理，campaign 另保存异常 traceback；guest round 返回非零时，在分析前以明确错误终止。
以该运行保存的 program-0012 重新执行 3 轮进行 QEMU 回归：3 轮均完成分析、checker 通过，
共 1 次实际注入；report 和最终 progress 状态均为 `complete`。单 worker、栈指纹和未启用路径的边界见
[故障注入说明](FAULT-INJECTION.md)。

## 恢复官方 Linux 6.12.1 基线：2026-11-26

本轮审阅三层补丁叠加后的最终源码，撤销基础 checker 层夹带的 extent-grow 回滚修复、
unlink 提前预留 inode 写权限、inline-data 长度修复、orphan-file 新增拒绝条件、xattr
新增拒绝条件及错误分支变化、`AGGRESSIVE_CHECK` 启用等改动。namespace 的重复字段写入
和成功路径多余调用也已移除；保留公式、checker、错误点观测及故障注入所需差异。
逐项说明和官方来源见 [源码基线](SOURCE-BASELINE.md)。

已完成的验证：

- 观测层生成器确定性检查和原始 CSV 身份校验通过，仍为 269 条记录、267 个源码位置。
- 故障层确定性生成、三层补丁重放及最终源码哈希校验通过。
- **21 项故障注入/源码测试、7 项观测测试通过**。源码测试检查恢复后的错误路径、
  unlink 操作顺序、namespace 写入次数，并确认篡改补丁清单外文件也会被拒绝。
- 完整开发树检查通过：86,630 个普通文件、62 个符号链接、5,757 个目录。
  86,581 个普通文件与官方内容相同，37 个上游文件有允许的插桩差异，12 个为新增插桩文件；
  无额外、缺失或内容不匹配的项。
- 使用 GCC 14、4 个编译任务构建 `bzImage` 成功。构建日志为
  [upstream-source-build-final.log](build/upstream-source-build-final.log)。构建中仍有
  `cpuset_write_resmask()` 的 objtool 提示；本实验没有修改该上游函数。
- [source-audit.json](build/linux-error-site-trace/source-audit.json) 与内核、配置及补丁
  一起绑定；启动 campaign 会重新核对整个开发树，并将该报告复制到结果目录。

本轮最终构建的 SHA256（历史记录，对应 `results/campaign-sqb1tzw4/` 归档的 bzImage；
本机重跑 `build.sh` 会因 bzImage 内嵌构建时间戳而产生不同的哈希，当前产物以
`build/linux-error-site-trace/build-binding.json` 为准）：

| 产物 | SHA256 |
| --- | --- |
| bzImage | `a1c5c754e3415a583ecec9e0260d3bc245d5545b8c5c27a7a61c7353606972bf` |
| injection.json | `4d565e8bea9aad2013cbef455b7ac124bafbda4e52ba040b6cc14fbbaef6e897` |
| 0002 注入补丁 | `a87d72abe08c30e979fa9e0952ee91225c624d04747d9cce6229d11b5f0fb62e` |
| source-audit.json | `cbec6c353d20a927dea15d3387af978faff74636a56081c0cfb63eb7e096f8a8` |

使用上述内核完成 QEMU 确定性回归，命令在本实验目录执行：

```sh
python3 -u scripts/run-campaign.py \
  --regression --replays-per-program 6 \
  --duration-seconds 900 --port 11892
```

本次结果见 [campaign-sqb1tzw4/report.json](results/campaign-sqb1tzw4/report.json)，
终端日志见 [upstream-source-regression.log](build/upstream-source-regression.log)。
运行耗时 151.74 秒，`status=complete`、`regression_passed=true`，2 个程序共执行 9 轮；
6 个注入轮次实际注入 9 次，覆盖 6 个不同错误点：

| site_id | 实际注入次数 |
| --- | ---: |
| 5 | 4 |
| 46 | 1 |
| 69 | 1 |
| 147 | 1 |
| 154 | 1 |
| 514 | 1 |

第一个程序的 7 轮实际注入次数依次为 `0,1,2,1,2,1,2`，验证单故障和双故障组合。
随后无公式的程序执行 2 轮，均为 `formula_events=0`、候选为空、实际注入为 0；
故意安排的计划分别计为 `blocked=1` 和 `not_reached=1`，验证门控不会沿用上一程序的状态。
9 轮原生执行及事件核对完整，checker 和稳定状态检查全部通过，无稳定状态不匹配、
无 checker finding、无新增内核诊断。18 份每 CPU trace 统计的 `overrun`、
`commit overrun`、`dropped events` 全为 0；卸载后的
[offline.json](results/campaign-sqb1tzw4/offline.json) 记录 `e2fsck_exit=0`。

这是确定性 fixture 的短程回归，不是 syzkaller 随机生成的长时间 campaign。
本次没有动态触发 extent-grow 的 site 67，不能据此声称复现了该缺陷或覆盖全部静态错误点。

## 运行期命名空间出口模型：2026-11-27

补齐 `mkdir` / `rmdir` / `unlink` / `rename` 的出错出口在**运行期**报出不一致的能力，
不再依赖卸载后的 `e2fsck`。原实现把"操作成功时应有的值"当预期，因此
"内存里已减/已加、但对应 dirty 提交失败"的退出看起来是自洽的；现在改为按**这次退出
实际提交了什么**判定，调用方传入控制流事实（`entry_removal_attempted`、`parent_committed`、
`entry_removed`、`inode_committed`、`dest_linked`、`source_linked`），检查点只读内存
（含内存中的目录块缓冲），不读设备：

三条 model 共用一条判据：**一次失败的 `ext4_mark_inode_dirty()` 不算已持久化**，所以
该 inode 在磁盘上留下的是变更前的值；检查器用调用方记录的"这次更新是否被 journal 接受"
把内存值折回 durable 值再比对。这正好覆盖"内存里已经减/已经加、但那次 dirty 没成功"的退出。

- `ext4_rmdir`：`rmdir_error_before_removal` / `rmdir_error_entry_removed_child_kept` /
  `rmdir_error_child_nlink_not_committed` / `rmdir_error_parent_nlink`。
  目录项写成功、子 inode 的 `clear_nlink` 也提交之后，删除即已生效，父目录就不许再计这个
  子目录——与"父目录这次 dirty 成功与否"无关，后者正是本缺陷；
- `__ext4_unlink`：`ext4_delete_entry` 返回后直接读 `de->inode` 判断名字是否已从块消失
  （写失败时缓冲已清零，返回值不足以判断），报 `unlink_error_entry_removed_link_count`；
- `ext4_rename`：`end_rename` 用 `ext4_find_entry` 在内存里复核源/目标两个名字，
  报 `rename_error_dest_linked_source_kept`；若发生覆盖替代，目标 inode 的判据用它**自己**
  的起始计数（`rename_error_target_link_count`），不借源 inode 的计数。

两个实测才暴露的模型缺口（blkdebug 载具才能命中，CSV 站点 #216/#41 命中不到）：

1. 失败发生在**子 inode**的 `mark_inode_dirty`（`ext4_rmdir:3288 inode #1213`）时，只跟踪
   父目录的提交状态会让模型沉默。补上 `old_child_nlink`/`child_committed` 后报
   `rmdir_error_child_nlink_not_committed before=2 expected=0 actual=2`；
2. `unlink` 的 `inode_committed` 参数起初被接受却未使用，任何删除后失败都看起来自洽。
   改为 `durable = inode_committed ? inode->i_nlink : old_nlink` 后报
   `unlink_error_entry_removed_link_count before=1 expected=0 actual=1`。

model 槽已满（`EXT4_CHECKER_MODEL_MAX 15`），三个新出口复用
`EXT4_CHECKER_MODEL_DIRECTORY_LINK_COUNT`，以 `source=` 区分。

**归属：判定逻辑在共享基座补丁里，不在注入生成器里。** 三个模型函数、原型与桩位于
`../ext4-counter-trace/patches/0001-counter-trace-core-and-probes.patch`
（`fs/ext4/counter_models.c` + `fs/ext4/ext4.h`），本实验把它当基线应用，所以两个实验的
checker 判定逻辑只有一份实现。call site 不共享：基座补丁在 `ext4_delete_entry()` 之前就
`ext4_reserve_inode_write()` 把 unlink 的 inode 缓冲钉住，恰好关掉了这些模型要找的窗口，
`restore_upstream_semantics()` 把它改回上游顺序，缺陷才在这里存在。因此
[configure-injection.py](scripts/configure-injection.py) 只做 EFI 门控与上游语义还原，
`0002` 补丁里既不再定义模型，也不再添加 hook（`grep -c 'void ext4_checker_'` 为 0）。

六类缺陷在两路证据上全部重跑（`scripts/repro-inventory.py`，内核 md5
`daf954294386e7ff245b63c30a9c1076`）：

| 用例 | 注入 | 运行期 violations | e2fsck | 对照 |
| --- | --- | ---: | ---: | --- |
| group extend | #337 EFI `kzalloc` | `block_bitmap=2` | 4 | valid / 0 |
| group extend | blkdebug sector 194 | `block_bitmap=2` | 4 | valid / 0 |
| group add | #316 EFI `kmem_cache_alloc` | 无模型 | 4 | valid / 0 |
| mkdir | #216 hit=1 | `mkdir_atomicity=1` | 4 | valid / 0 |
| mkdir | blkdebug sector 328 | `mkdir_atomicity=1` | 4 | valid / 0 |
| rmdir | #216 hit=1 | `directory_link_count=1` (`rmdir_error_parent_nlink`) | 4 | valid / 0 |
| rmdir | #41 hit=0 | `directory_link_count=1` (`rmdir_error_entry_removed_child_kept`) | 4 | valid / 0 |
| rmdir | blkdebug 928（子 inode dirty 失败） | `directory_link_count=1` (`rmdir_error_child_nlink_not_committed`) | 4 | valid / 0 |
| unlink | #216 hit=0 | `directory_link_count=1` (`unlink_error_entry_removed_link_count`) | 4 | valid / 0 |
| unlink | #41 hit=0 | `directory_link_count=1` (同上) | 4 | valid / 0 |
| unlink | blkdebug 928 | `directory_link_count=1` (同上) | 4 | valid / 0 |
| rename | #216 hit=0／hit=1 | `directory_link_count=1` (`rename_error_dest_linked_source_kept`) | 4 | valid / 0 |
| rename | #41 hit=0 | `directory_link_count=1` (同上) | 4 | valid / 0 |
| rename | blkdebug 928 | `directory_link_count=1` (同上) | 4 | valid / 0 |
| 负例 mkdir #216 hit=0、rmdir #216 hit=0、unlink #216 hit=1 | 同站点 | 0 | 0 | valid / 0 |

负例证明新模型没有把"目录项还在、链接数未变"的干净退出误报为缺陷。逐用例命令、
命中矩阵与未采用站点的原因见 `results/FINAL-REPRO-MAP.md`（`results/` 被 .gitignore 忽略）。

上表每一行都由 `-v5*` 存档支撑（同一内核 `daf95429…`）。`-v5` 是在模型判定逻辑搬进共享基座
补丁、`0002` 不再生成模型之后，从最终源码树重跑的一整轮（15 个故障档 + 3 个负例）；与搬迁前
`-v4*` 存档的 (case, carrier, site, plan, 故障/对照 `e2fsck`, `violations`, `reproduced`) 逐条
比对完全相等（18/18），随后删除了 `-v4*` 副本。负例仍全静默。

21 项故障注入测试、7 项观测测试、`run-smoke.sh`（`error_site_smoke=passed`、`failures=[]`）
及完整源码审计（86,630 个普通文件、37 个插桩差异、12 个新增文件）在改动后全部通过。

### 调用方抬升点：site 588–591（2026-11-28）

`#216` 的缺陷可以抬到调用方而不改变控制流。把 `ext4_mark_inode_dirty()` 这个调用整段
跳过，返回值直接是 `-EIO`，上层仍走各自的回滚/错误出口；但 `__ext4_mark_inode_dirty()`
根本没被调用，因此不会有人 `ext4_error_inode_err()`，也不会置 `EXT4_ERROR_FS`。
四个命名空间操作各取一处调用方：

| 站点 | 原始树坐标 | 被跳过的调用 | 缺陷窗口 |
| --- | --- | --- | --- |
| 588 | `namei.c:2170` 列 9 | `add_dirent_to_buf()` 的 `mark_inode_dirty(handle, dir)` | 目录项已插入，父目录 mark 失败 |
| 589 | `namei.c:3210` 列 11 | `ext4_rmdir()` 的 `mark_inode_dirty(handle, dir)` | 目录项已删、子 inode nlink 已清，`ext4_dec_count(dir)` 只改了内存计数 |
| 590 | `namei.c:3277` 列 12 | `__ext4_unlink()` 的 `mark_inode_dirty(handle, dir)` | 目录项已删，目标 inode 尚未 `drop_nlink()` |
| 591 | `namei.c:3949` 列 11 | `ext4_rename()` 的 `mark_inode_dirty(handle, old.inode)` | 目标目录项已发布，源 inode nlink 未增加 |

四条记录都以 `call_instance=0` 追加进[复核表](../../realistic_review.csv)（非 LLVM 抽取），
策略为 `failure=-EIO, guard=true`；可注入数 229 → 233。三条错误出口（`end_rmdir`、
`out_handle`、`end_rename` 且 `whiteout==NULL`）都不经过 `ext4_std_error()`，所以失败不会
被改写成 `EXT4-fs error`。

`--warm-cache` 让 `repro-inventory.py` 与 fixture 的两处 `drop_caches` 都不执行，
运行目录写入 `cache-policy.txt` 作为证据。同一内核（md5 `5ad19be9…`）四条命令与结果：

```bash
python3 scripts/repro-inventory.py mkdir  --carrier efi --site 588 --hit 0 --warm-cache --label warm
python3 scripts/repro-inventory.py rmdir  --carrier efi --site 589 --hit 0 --warm-cache --label warm
python3 scripts/repro-inventory.py unlink --carrier efi --site 590 --hit 0 --warm-cache --label warm
python3 scripts/repro-inventory.py rename --carrier efi --site 591 --hit 0 --warm-cache --label warm
```

| 用例 | plan | 故障 syscall | 运行期 violations | e2fsck | dmesg `EXT4-fs error` | 故障后快照 |
| --- | --- | --- | --- | --- | ---: | --- |
| mkdir | `plan 0 588 1 12975654081863561622` | `-1/errno=5` | `mkdir_atomicity=1` | 4，`项 "child" 含有已删除或未使用的 inode 1213` | 0 | valid（namespace/relations 均 0） |
| rmdir | `plan 0 589 1 14363515788862112150` | `-1/errno=5` | `directory_link_count=1`（`rmdir_error_parent_nlink before=5 expected=4 actual=5`） | 4，`Inode 2 的引用计数为 5，应为 4` | 0 | valid（全 0） |
| unlink | `plan 0 590 1 14778449550335205491` | `-1/errno=5` | `directory_link_count=3`（`unlink_error_entry_removed_link_count before=1 expected=0 actual=1`） | 4，`独立的 inode 1213` | 0 | valid，`namespace_mismatched=1` |
| rename | `plan 0 591 1 6176037868149443573` | `-1/errno=5` | `directory_link_count=3`（`rename_error_dest_linked_source_kept before=1 expected=2 actual=1`） | 4，`Inode 1213 的引用计数为 1，应为 2` | 0 | valid，`namespace_mismatched=1` |

四档控制运行都是 `snapshot=valid`、e2fsck 0；四个站点在热缓存下的 trace 均为
`eligible=1 allowed=1 injected=1`。`directory_link_count` 记 3 次是因为该模型除出口 hook
外还会在随后的快照扫描里再记（`checks=2409` 为全 inode 扫描），签名相同。

快照列要分两件事看：`valid` 表示快照机制本身仍可用（`reason=stable`，没有
`EXT4_ERROR_FS`），而 unlink/rename 的 `namespace_mismatched=1` 是快照**独立发现**了
注入造成的落盘不一致（悬空 inode / 两个名字一份链接计数），属于检出而非失效；rmdir 的
父目录链接数不在快照扫描范围内，只有出口模型报告。

对照 `#216`（同一内核）：mkdir 得到同样的 `mkdir_atomicity=1` 与 e2fsck 4，但 dmesg 有
3 条 `EXT4-fs error`、故障后快照 `invalid(concurrent_or_unhealthy)`。也就是说，抬升后
缺陷判断不变，只是不再需要冷缓存、也不再让快照通道失效。

上面六类缺陷的表格来自内核 `daf95429…`；本轮补丁增量是 namei.c 里多了四个调用方包装，
不同站点的选择器与包装互不影响，因此其余各行未重测。新内核 `5ad19be9…` 上实测的是本节
四个抬升点与 `#216` 的 mkdir 对照，结论与旧档一致。

证据目录命名说明：`-v5` 是模型搬迁后的整轮存档，其中 `-v5b` 是 `#41`/rename `#216 hit=1`，
`-v5c` 是 rename `#41`，`-v5n` 是三个负例。所有批次都在同一内核 `daf95429…` 上完成。

## 注入保真度：`buffer_uptodate` 只对已在盘上的 buffer 生效（2026-11-28）

`campaign-3827vd75` 结束时的 `e2fsck -fn` 报"未被连接的目录 inode"（未被连接的目录 inode 12、
Links=4、引用计数 2 应为 1），而运行期 checker 无 violation。三格对照证明这是注入本身造出的
状态，不是内核缺陷：在**脏且仍被 journal 钉住**的目录块上清 `BH_Uptodate`（站点 `#386`，
`__ext4_find_entry` 的读完成检查），随后同一块被重新读取，页被替换成较旧的盘上内容，待提交的
`mkdir` 目录项随 checkpoint 丢失，子 inode 仍保持 `nlink=2`。

| 对照 | 注入 | 重读该块 | rmdir | e2fsck |
| --- | --- | --- | --- | ---: |
| A2 | `#386` `call=1 occurrence=1`，`injected` | 是 | EIO(5) | 4 |
| C | 同上，不重读 | 否 | EIO(5) | 0 |
| B | `#386` `call=1 occurrence=3`（目标目录项已 checkpoint） | 是 | EIO(5) | 0 |

块层错误无法让一条脏且仍被 journal 钉住的 buffer 失效；上游 `ext4_simulate_fail_bh()` 也只在
刚读完的 buffer 上使用。因此 [configure-injection.py](scripts/configure-injection.py) 对全部
14 个 `buffer_uptodate` 站点统一加运行期守卫 `!buffer_dirty(bh) && !buffer_jbddirty(bh)`：
buffer 仍持有未落盘内容时计划记为 `blocked`，不清标志；内容已经落盘（读完成，或同步写已返回，
如 `sync_dirty_buffer()` 之后）时行为与之前一致。[injection.json](injection.json) 逐条记录该
`guard` 和 `reason=object_state_mutation_only_for_a_buffer_already_on_disk`，
229 条可注入 / 36 条只观测的计数不变；`0002` 补丁只改了这 14 条守卫表达式。

守卫后内核 md5 `225233fb233a5b9135291584cf60703a` 上的 A/B 回归（同一二进制、同一站点、
同一上下文 `6652081758307318381`）：

| 变体 | 目标 buffer | 计划 | 结果 | e2fsck |
| --- | --- | --- | --- | ---: |
| A：`mkdir`→`rmdir`，rmdir 查找到未 checkpoint 的目录块 | 脏、journal 钉住 | `1 386 1 …` | `allowed=0`，`status=blocked`，rmdir 返回 0 | 0 |
| B：目标目录项已 checkpoint，rmdir 冷读该块 | 干净 | `1 386 3 …` | `status=injected`，rmdir EIO(5)，条目仍在 | 0 |

完整源码审计仍为 `86,630` 个普通文件、`37` 个插桩差异、`12` 个新增文件。

同一个新内核上重跑了 18 例矩阵（新存档 `-v5g*`，原 `-v5*` 不动）：18/18 与 `-v5` 的
`(case, carrier, site, occurrence, 故障/对照 e2fsck, violations, reproduced, fault_syscall)`
逐项相同，只有栈指纹 `context` 随重建变化。`#216`（读完成，buffer 干净）与 `#41`
（`-o sync` 下 `sync_dirty_buffer()` 已返回，buffer 干净）的计划在 `session.txt` 中仍是
`status=injected`，三个负例仍全静默，故写入侧与读完成侧的既有覆盖都没有被守卫削弱。

## campaign 吞吐与窗口边界（2026-11-29）

2026-11-28 的 6 小时运行在 2,465 秒时因 `invalid_stable_snapshot` 中止：注入到 `#5`/`#386`
这类会在 callee 内自己报错的站点会把文件系统置成 `EXT4_ERROR_FS`，`counter_snapshot` 从此
返回 `invalid(concurrent_or_unhealthy)`，旧逻辑把它当成执行器故障。同一批运行还浪费在每轮
十几次 SSH 握手和每条 kcov 记录的单独 `write()` 上。本次改动：

| 变化 | 实现 | 效果 |
| --- | --- | --- |
| SSH 连接复用 | `Guest` 用 `ControlMaster=auto` + `ControlPersist=600`，`close()` 时 `-O exit` | 单次往返 853 ms → 101 ms |
| kcov 缓冲写 | `syz-runtime.h` 的 spool 改为 1 MiB 缓冲，`ct_kcov_finish()` 先 flush | 每轮 `write()` 33,591 → ~1 次，trace.txt 9.4 MB → 0.5 MB |
| 模型计数通道 | `guest-round.sh` 在工作负载前后各采 `invariant_summary`；`invariant_delta()` 按 `*_violations` 增量判定 | `EXT4_ERROR_FS` 之后仍能报缺陷 |
| 快照致盲容忍 | 报告新增 `snapshot_blind`、`fs_error_lines`；只对 `concurrent_or_unhealthy` 放行 | 注入不再终止 campaign |
| 序列窗口边界 | 只在 `counter_trace_state` 的 `active=0` 时开关窗口，必要时重开 | 后台 kworker 写域不再跨边界 |

同参数（`--programs 8 --calls 20 --replays-per-program 12 --seed 1 --continue-on-finding`）
的 600 秒运行 `campaign-z3_lb7p_`：80 轮、37 次实际注入、42 个不同联合序列，状态 `complete`，
e2fsck 0；80/80 轮的 `target-start.json` 都是 `active=0`，checker `integrity_issues` 全空。
单轮墙钟 15.7 s → 3.9 s（TCG，无 KVM）。

边界改动是必需的而非可选的：同一批参数、未加该改动的 `campaign-_e95bv3h` 在第 50 轮遇到
kworker 的 `BLOCK.ALLOC` 写域跨过窗口，`target-start.json` 为 `active=1`，该轮出现
`unmatched_end:1113` 与 `active_interval_endpoint`，`invalid_trace` 使 campaign 转
`incomplete`。旧 153 轮运行未出现，但 1/50 的频率在 6 小时里几乎必然发生。

模型计数通道的端到端证据：`plan 5 588 1 …`（`add_dirent_to_buf` 的
`ext4_mark_inode_dirty` 抬升点）注入后，`invariant-after.txt` 相对 before 记
`model_mkdir_atomicity_violations=1`、`violations_total=1`、
`last_violation=model=mkdir_atomicity source=failed_mkdir_entry_published parent=12 child=18 err=-5`；
dmesg 有同名 `EXT4 invariant violation`，e2fsck 4（`项 "empty-1" 含有已删除或未使用的 inode 18`），
而快照仍 `valid`、`fs_error_lines=0`。同 seed 重跑得到同一结论（两次运行上下文指纹不同）。
需要注意的是，任何站点在 callee 内报错都会让 `EXT4_ERROR_FS` 之后的 `counter_snapshot` 致盲；
旧 6 小时运行里有 0 轮报出 `mkdir_atomicity`，因为它当时还没有这 4 个抬升点（265 个站点、
`max site_id=587`），新内核 269 个站点、`max site_id=591`。

### finding 归因：只有本轮注入造成的缺陷才算新 finding（2026-11-29）

上述六小时命令行在 95 秒时停止，`status=finding`。第 17 轮确实命中了缺陷
（`plan 5 588 1 …`，`mkdir` 返回 `-EIO` 但目录项已发布，`model_mkdir_atomicity_violations=1`，
e2fsck 4），但同一处证据同时让 `complete=False`，于是 `--continue-on-finding` 没有生效。
两个原因都在归因上，不在检测上：

1. `unrecovered_final_gap` / `confirmed_mismatch` 是**缺陷**，不是证据完整性故障
   （`R-LINK:18` 结束时仍差 1，就是"失败但已发布目录项"的形态）。它们现在计入
   `checker_observed_mismatch`，不再进入 `issues`，因此该轮 `complete=True`。
   只有 `invalid_trace`、`no_valid_stable_confirmation` 这类仍判为不可用；快照致盲时
   `single_writer_unverified_episode` 继续放行。
2. campaign 全程复用一次挂载，前面注入留下的盘上不一致会被后续每一轮重新看到：模型计数器
   是单调的、快照也一直报同一批 inode。因此：
   - `invariant_delta` 只认**本轮新出现**的违规类（before=0 → after>0），且本轮没有实际注入时为空；
   - `stable_mismatch` 只看快照不一致数**增加**（after > before）；
   - `checker_finding` 还要求 `target-before.json` 显示盘在轮次开始时是干净的，且
     `session.txt` 里 `injected>0`；
   - 其余情形记为 `checker_observed_mismatch=true`（保留证据），`mount_dirty_before` 记录
     轮次开始时盘是否已脏。

用这版逻辑离线重跑 900 秒 campaign `campaign-6ucu4hug` 的 213 轮：修复前 121 轮报 finding，
其中 120 轮是同一份旧损伤的重复观察；修复后只剩 1 轮
（`program-0000/round-0016`，唯一一次 `mkdir_atomicity` 新违规）被归因为本轮缺陷。
该 campaign 连续跑到 15 个 program / 213 轮 / 140 次注入才用满 900 秒预算，
不再在中途因缺陷退出；e2fsck 4 与 `mkdir_atomicity` 缺陷一致。

### 含状态错误点只观测，不再注入（2026-11-29）

3 小时命令在 667 秒 / 165 轮停下（`campaign-_mfvge7u`，165 轮 / 110 次注入）。
第 164 轮注入 `call=3/8/10` 的 `site 5/386/134`；其中 `site 386` 是
`__ext4_find_entry` 里的 `buffer_uptodate` 对象状态突变——清掉一个已经在盘上的
目录块的 uptodate 之后，`__ext4_find_entry:1640` 自己报错：

```
EXT4-fs error (device vdb): __ext4_find_entry:1640: inode #1387: comm program-0011: reading directory lblock 0
```

`ext4_handle_error()` 随即置 `s_mount_state |= EXT4_ERROR_FS`。`ext4_ct_stable()` 检查
这一位，且本次挂载卸载前不会清除，于是 `counter_snapshot` 从此永远
`invalid(concurrent_or_unhealthy)`；第 165 轮两个快照都无效，checker 报
`target:no_valid_stable_confirmation`，`complete=False`，campaign 停。

清掉盘上元数据 buffer 的 uptodate 与真实 I/O 损坏无法区分，ext4 把整次挂载置为错误
状态是正确行为；但在"整次 campaign 只挂载一次"的前提下，它会让其余所有轮的
namespace / relations 快照检查失效，只剩模型计数器。因此：

- `injection.json` 里 `reason` 含 `object_state` 的 14 条（`clear_buffer_uptodate()`）
  仍然追踪、进入 `joint.jsonl` 和候选统计，但 campaign **默认不再计划注入**；
  `--inject-object-state` 可恢复。campaign 可注入点从 233 降到 219，其余 50 条只观测。
- 这 14 个载具的价值在定向复现：18 例矩阵由 `scripts/repro-inventory.py` 直接指定
  站点与载具注入，不经过 campaign 的计划过滤，`#216`（`__ext4_get_inode_loc`）与
  `#41`（`__ext4_handle_dirty_metadata`）的读完成/写侧结论不受影响。

不是所有致盲都来自这 14 个点：任何 callee 自己报错的注入（例如 journal abort）都可能
仍置位 `EXT4_ERROR_FS`。真发生时，当前逻辑会在下一轮按 `no_valid_stable_confirmation`
判 `incomplete` 并停止——这是有意的取舍：宁可停下，也不用只剩模型计数器的弱证据硬跑完
整个预算。

验证（同 seed、600 秒，`campaign-75ta0k36`）：11 个 program / 144 轮 / 83 次注入 /
607 秒，`complete=false` 的轮次 0，144 轮里计划里出现对象状态点的次数 0，
`snapshot_blind` 0 轮，dmesg 里 `EXT4-fs error` 0 行；唯一被归因的缺陷轮仍是
`program-0000/round-0016`（`site 588`，`model_mkdir_atomicity_violations: 0→1`），
e2fsck 4。也就是说快照通道全程可用，`checker_observed_mismatch` 的 128 轮都是
第 17 轮留下的已知损伤的重复观察，不是新的致盲。


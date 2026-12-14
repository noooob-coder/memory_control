# Memory Guardian V2.1

面向共享 Linux 训练容器的主机内存**观察、模拟与作业保护工具**。开发基线：[V2.1.md](V2.1.md)。

`observe` 在前台有限次采样，输出 JSON Lines；`summary` 只从标准输入读取一次运行的结果。两者均不安装服务、不写业务文件、不发信号、不修改 PAM/cgroup、不操作 GPU 或用户终端。**不是限额执行器，不能保证预留内存或防止 OOM。**

## 快速验证

在仓库根目录执行（Linux、Python 3.10+，仅标准库）：

```sh
/usr/bin/python3 -IBS -m unittest discover -v
/usr/bin/python3 -IBS memguard.py observe
/usr/bin/python3 -IBS memguard.py observe --samples 56 | /usr/bin/python3 -IBS memguard.py summary
```

默认只采样一次。56 次全局采样约 11 秒，并非输出 56 行。共用同一可见 cgroup v2 根、有限数字形式的 memory.max、swap 关闭、/proc 和 /dev/shm 可读为本版部署假设。按进程的有效 UID 统计所有非 root 账号，低 UID、新增账号和没有本地 passwd 条目的 UID 都自动纳入，不需要重启。UID 0 只作为全局背景，混合身份进程不允许执行清退。采样结果含 UID 和进程分组信息，请保存在管理员受控位置，勿提交到公开仓库。

* 子进程每 200 ms 采样，父进程通常每 2 秒更新用户，高压时目标 400 ms；风险切换与末次样本立即输出。进程间使用匿名非阻塞消息发送，输出堵塞时可能丢包；检查 seq、dropped、stale 和退出码。不是实时调度保证。
* 所有容量都是字节，growth_Bps 为字节/秒，时间戳 sampled_at 为 Unix 秒。effective_estimate 只是估计；tte_s 为 null 表示趋势不足，非无限安全。
* uid_stats 持续按非 root UID 汇总。rss_total 为匿名、共享及文件 RSS 之和，可能重复计数，不等于独占内存。额度判断仍采用匿名 + 共享 RSS 与匿名残差交叉核验。
* 只有手动 observe 才进行增长窗口分析、共享内存目录巡检、紧急快速扫描与 TTE 估算。auto、protect、dry-run 常态仅读各进程 status 聚合 UID，不建立作业明细或进程增长历史。
* level=unknown、scan_error、stale、missed 均需要检查。采样缺失不是正常内存余量。`dry-run`、`auto` 和 `protect` 遇到证据不全时暂停判定。

未采集程序参数、环境变量、文件内容或 GPU 数据。启动时只在观察器自身的硬限制范围内尝试提升 NOFILE 软限制，退出不改变登录会话。测试通过模拟输入复核高压分支，不需要在训练节点上分配大量内存。


## 如何复核增长

`observe` 保留相邻两次用户扫描的 `uid_raw_delta`，另输出 `growth_review`。按单调时间在最近 2～10 秒内选取最近和最远两个可用基线，相同则只报一次；不足 2 秒时为空。每个窗口包含：

* `anon_shmem_delta`：容器 anon + shmem 净增量。只有容器和 UID 均净增长，并且至少有一个相邻区间同步增长，才按用户原始增量降序列出 `uid_hints`。用 `aligned_intervals / intervals` 区分单次突增和多次同步增长。新出现的 UID 以零为基线。
* `groups`：仅列出整个窗口每次都在保留列表内（全局前十组、其他各活跃 UID 的最大组和可识别训练启动器组）、且 UID、SID、PGID、组长启动刻度均一致的增长组。新组、缺失组长或缺少中间记录的组不关联。它不是完整进程树，不能用作查杀名单。
* 漏扫、扫描报错、未知或超时样本不参与比较；丢包或全局采样间隔超过 500 ms 时从新样本重建历史。即便同步增长也可能来自 fork 共享页、其他用户或采样偏差。没有线索不代表没有泄漏。

## 如何阅读 summary

可用 `/usr/bin/python3 -IBS memguard.py summary < run.jsonl` 离线复盘单次运行。逐行处理，不读取当前 /proc 或 cgroup。不要拼接多次运行；序号倒退、空输入或格式错误会报错。

* `reached_end` 只说明是否收到计划的最后一条，旧版缺少计划采样数时为 null。检查 `quality` 的丢包、超时、采样断点、扫描错误、不完整扫描与计数器回退；未出现的计数为零。seq 正常跳号不等于丢包。
* `levels`、`shm_levels` 是输出记录数，不是持续秒数。另报最小有效余量、共享内存峰值百分比。过期记录不纳入峰值。`event_increases` 只累计可比较快照间 max、oom、oom_kill 的非负增量，不包含首样本前历史，空对象表示没有可比较增量。
* `uid_peaks` 是每个 UID 原始 RSS（匿名 + 共享）峰值及所在序号、标记和当时的残差估计；`peak_growth_hints` 报同步增长窗口中最高平均原始增长率（字节/秒）。用 seq 回查原始 JSONL，不能据此认定超额或泄漏。
* 退出码 1 表示未收到计划末条或无有效全局读数，2 表示输入错误。退出码 0 不代表所有扫描完整或无告警。管道运行时建议 Bash 启用 `set -o pipefail`，同时检查观察器退出码。

## 阶段三至六：操作和测试

冻结文档描述原始规划；以下为当前实现范围。阶段一、二的观察与复盘保持独立。运行前请核对分支和当前容器，使用可信的本地代码目录，不从用户可写目录加载模块。

### 只模拟，不发信号

```sh
set -o pipefail
/usr/bin/python3 -IBS memguard.py dry-run --samples 3001 | /usr/bin/python3 -IBS memguard.py summary
```

本轮第五阶段改为约 10 分钟的前台观察，不能替代生产负载覆盖。检查 `reached_end`、`quality`、`decisions`、`event_increases`。模拟器只读管理员额度，不发信号、不发通知、不写审计。查看每条记录的 `decision` 了解理由；`would_term`、`would_kill` 是建议次数，不是作业数。实际投递见 `intervention`，汇总 `interventions` 统计成功发信号的进程次数，不代表已释放内存。

* 640 / 704 GiB 预警。默认 768 GiB 触发复核，特批不消除全局压力判断。用户的原始用量和匿名残差估算均达到有效额度，即进入个人超额复核。即使内存不涨、缓慢下降或全局空闲，也无需证明泄漏。全局预留优先于个人额度与特批，低宿主余量本身不触发清退。
* personal_limit：匿名 RSS 不超过容器 anon、可识别训练组的匿名 RSS 合计占该用户过半时，选该用户最大的合规训练组核验。不同作业共享同一 UID 上限。未确认、不完整或明显重复计数时不清退。不使用单进程 RSS 作为个人额度。
* 只有 global_reserve 和 personal_limit 能触发执行。常驻模式不做泄漏分析，不按增长率或 TTE 杀进程。个人触线时在同一轮重新汇总并读取作业信息；全局余量不足时直接带作业信息采集。
* 仅识别组长为 torchrun、pt_elastic、deepspeed 或 accelerate 的有限进程树；允许的子进程名见 jobs.py。名称不是身份证明。UID、SID、PGID、启动刻度、父子关系、终端和成员均需核对。缺组长、孤儿成员、跨组子进程、未知进程、超过 128 个成员、阻塞或停止态均放弃；Z 排除。普通 Python 单进程、改名进程、分组复杂的训练可能无法覆盖。
* 无法保证 768 GiB 强制封顶；突发内存耗尽可能比观察窗口更快。共享页重复计数、内核调度延迟、用户态归因和检查与执行间的竞争无法完全消除。

### 管理额度及事件

管理员命令格式（`USER` 替换为非 root 本地账号或带引号的数字标识，如 `'#1001'`）：

```text
/usr/bin/python3 -IBS memguard.py grant USER 1100G --ttl 12h
/usr/bin/python3 -IBS memguard.py grants
/usr/bin/python3 -IBS memguard.py revoke USER
/usr/bin/python3 -IBS memguard.py events USER
```

额度范围 (768,1880] GiB；TTL 为正整数加 s/m/h/d，按 UTC Unix 时间到期，下次读取恢复默认。grants 按 UID 显示 [字节数, 到期时间]。UID 重用前必须撤销并处理历史数据。主库位于本地 /var/lib/memory-guardian/admin.db（root 0600），首次写入才建库。额度变化与审计同一事务。授权意图与执行结果分开，只有意图不表示投递成功。用户版本是最近 50 条事件的副本，原子替换，永不作为可信审计源。普通用户只能通过无参数 events 查询自身；需要管理员另行分发可读程序和可遍历的状态目录，不能直接进入 /root。数据库不自动轮转或备份，容器重建后不保证保留。

### 第六阶段：显式授权一个训练组

**protect 是单作业真实信号模式。全用户模式见下节，两者互斥。** 用法：`/usr/bin/python3 -IBS memguard.py protect --leader PID --samples N`。仅在核实组长 PID 和作业、确认可接受丢失未保存进度后运行。前台有限次，独占锁 /run/memory-guardian.lock；启动检查容量 2008 GiB、swap 上限为零、受管账号和组边界。每次重新启动都要重新授权。不会按 UID 清场，不会自动改选其他作业。

Guardian 先记录审计意图，执行器收到提案即唤醒重新采样，固定 pidfd、复核成员身份，直接 SIGKILL；无 SIGTERM、无宽限期、无需等待下一轮确认。样本过期、身份变化或阈值复核未通过时拒绝执行。已发信号无法撤回，未保存进度可能丢失。

### 回归

运行上方 unittest discover。测试使用合成指标、临时数据库和独立 PTY。Linux root 集成测试只向测试自行启动的独立会话子进程投递真实信号，验证首个触线样本直接 SIGKILL；无 root 或 pidfd 时需检查跳过项。不会向正在运行的训练任务发测试信号。真实 checkpoint、NFS 停顿、OOM 不在测试节点上人为制造。

## H200 容器内常驻部署（模拟或自动保护）

安装布局：/opt/memory-guardian/releases/版本号 为 root 所有的应用副本，/opt/memory-guardian/current 指向当前版本。/usr/local/bin/memguard 用 /usr/bin/python3 -IBS 启动前台 CLI；/usr/local/bin/memguardctl 仅限 root，运行 service.py。**start-auto 会真实终止符合条件的训练进程，可能丢失未保存的进度。** 此服务既不清空用户的所有进程，也不修改 cgroup。全用户指 UID 范围，不代表所有程序都是终止目标。

* 从模拟切换到自动：`memguardctl stop && memguardctl start-auto`。检查 `memguardctl status` 中 state=running、mode=auto、scope=all_nonroot。切回模拟：`memguardctl stop && memguardctl start`。已经发送的信号不可撤回。
* auto 沿用 dry-run 的判定和训练组边界，所有非零 UID 同等适用。进程组符合条件后无需管理员提供 PID；先记审计，再由唯一执行器复核和发信号。一次处理一组，执行结束或提案失效后清空历史、冷却 4 秒再独立评估。相同 UID、组长 PID、启动时刻的组合在本轮内不重复启动清退。重启后重建历史，重新判定。无法确认的普通 Python 进程、SSH、编辑器和系统服务不按内存排名清退。
* 管理员核对：`memguard events USER` 查询意图和结果。日志里的 would_kill 是判定，只有 intervention.sent 才表示成功投递。users 只统计当前活跃非 root UID 数，不是静态账号总数。

* 模拟启动：`memguardctl start`，约 2 秒后用 `memguardctl status` 查看状态、采样序号、活跃账号数、判定和重启次数。重复启动不会创建第二套采集器。
* 停用或回滚到未启用状态：`memguardctl stop`。等待完成，再检查 status 输出 stopped（退出码 1）。保留日志和版本目录。切换已核验的版本前先停用，切换 current 后手动启动。
* 守护进程仅在本容器存活期间有效。它会在所选模式的子进程退出或 15 秒无输出时重启采集，重试退避 1～30 秒；每 432001 次样本正常换一轮。自身崩溃、容器重启或重建不自动恢复，须由管理员或平台重新启动/部署。
* 日志 /var/log/memory-guardian/samples.jsonl 仅 root 可读，32 MiB 一份，保留 4 个历史文件和当前文件。可能跨多轮或只含部分运行，不能直接当作完整单次输入传给 summary。运行状态和独占锁在 /run/memory-guardian/。不把采样记录或密钥提交到仓库。

## 全局预留保护 global_reserve

按 2008 GiB 容器预算减去 1880 GiB 共享目标，力争留出 128 GiB（root、系统和应急共用，不再重复预扣）。**这不是内核保留或 UID 实际占用硬上限**。以容器 local_estimate 为准，含折扣后的可回收缓存，不把宿主单独吃紧归责于本容器。仅有共享只读 cgroup 时，突发耗尽、调度延迟或无法确认目标仍可能阻止及时回收。

| 容器估算余量 | 全局预留路径 |
|---|---|
| ≥256 GiB | 正常；个人额度仍独立生效 |
| [192,256) GiB | 预警，UID 扫描由 2 秒提速到目标 400 ms，不按排名清退 |
| [128,192) GiB | 加快 UID 汇总，不因增长率清退 |
| <128 GiB | 当轮核验后直接 SIGKILL 最大合规训练组 |

* 余量精确等于 128 GiB 不触发全局清退。只看容器自身 local_estimate；宿主机单独吃紧不触发。无写回宽限期，临时写入峰值也可能触发。个人额度独立执行。
* 排名使用匿名和共享 RSS，可能重复计数。跳过 root、未验证组、已处理组、阻塞组和明显虚高的单组。无核验目标只告警。查看 decision.reason 和实际 intervention。切回模拟：memguardctl stop && memguardctl start。

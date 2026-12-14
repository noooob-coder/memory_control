# Memory Guardian V2.1

面向共享 Linux 训练容器的主机内存**观察原型**。开发基线：[V2.1.md](V2.1.md)。

`observe` 在前台有限次采样，输出 JSON Lines；`summary` 只从标准输入读取一次运行的结果。两者均不安装服务、不写业务文件、不发信号、不修改 PAM/cgroup、不操作 GPU 或用户终端。**不是限额执行器，不能保证预留内存或防止 OOM。**

## 快速验证

在仓库根目录执行（Linux、Python 3.10+，仅标准库）：

```sh
/usr/bin/python3 -IBS -m unittest discover -v
/usr/bin/python3 -IBS memguard.py observe
/usr/bin/python3 -IBS memguard.py observe --samples 56 | /usr/bin/python3 -IBS memguard.py summary
```

默认只采样一次。56 次全局采样约 11 秒，并非输出 56 行。共用同一可见 cgroup v2 根、有限数字形式的 memory.max、swap 关闭、/proc 和 /dev/shm 可读为本版部署假设。账号范围是本地 /etc/passwd 中家目录位于 /user_mount/home/ 的非 root UID；修改账号后重启观察进程刷新。其他 UID 只作为残差背景计入。采样结果含 UID 和进程分组信息，请保存在管理员受控位置，勿提交到公开仓库。

* 子进程每 200 ms 采样，父进程通常每 2 秒更新用户，高压时目标 400 ms；风险切换与末次样本立即输出。进程间使用匿名非阻塞消息发送，输出堵塞时可能丢包；检查 seq、dropped、stale 和退出码。不是实时调度保证。
* 所有容量都是字节，growth_Bps 为字节/秒，时间戳 sampled_at 为 Unix 秒。effective_estimate 只是估计；tte_s 为 null 表示趋势不足，非无限安全。
* uid_stats 是按进程汇总的 RSS 分项，raw_flag=review 只表示需要核实；residual_hint 是保守估计，**不可当作 PSS**。uid_raw_delta 与 group_hints 也不能证明实际增量来自该用户或同一作业。missed 非零时不计算残差。
* shm.level 单独报告共享内存容量压力。fallback 为极危且无新鲜用户快照时的快速扫描提示，元组为 RSS 字节、PID、启动时钟刻度。不得将其直接用于发送信号。
* level=unknown、scan_error、stale、missed 均需要检查。采样缺失不是正常内存余量。生产守护、通知、特批和进程干预均不在本阶段。

未采集程序参数、环境变量、文件内容或 GPU 数据。启动时只在观察器自身的硬限制范围内尝试提升 NOFILE 软限制，退出不改变登录会话。测试通过模拟输入复核高压分支，不需要在训练节点上分配大量内存。


## 如何复核增长

`observe` 保留相邻两次用户扫描的 `uid_raw_delta`，另输出 `growth_review`。按单调时间在最近 2～10 秒内选取最近和最远两个可用基线，相同则只报一次；不足 2 秒时为空。每个窗口包含：

* `anon_shmem_delta`：容器 anon + shmem 净增量。只有容器和 UID 均净增长，并且至少有一个相邻区间同步增长，才按用户原始增量降序列出 `uid_hints`。用 `aligned_intervals / intervals` 区分单次突增和多次同步增长。新出现的 UID 以零为基线。
* `groups`：仅列出整个窗口每次都在前十组、且 UID、SID、PGID、组长启动刻度均一致的增长组。新组、缺失组长或缺少中间记录的组不关联。它不是完整进程树，不能用作查杀名单。
* 漏扫、扫描报错、未知或超时样本不参与比较；丢包或全局采样间隔超过 500 ms 时从新样本重建历史。即便同步增长也可能来自 fork 共享页、其他用户或采样偏差。没有线索不代表没有泄漏。

## 如何阅读 summary

可用 `/usr/bin/python3 -IBS memguard.py summary < run.jsonl` 离线复盘单次运行。逐行处理，不读取当前 /proc 或 cgroup。不要拼接多次运行；序号倒退、空输入或格式错误会报错。

* `reached_end` 只说明是否收到计划的最后一条，旧版缺少计划采样数时为 null。检查 `quality` 的丢包、超时、采样断点、扫描错误、不完整扫描与计数器回退；未出现的计数为零。seq 正常跳号不等于丢包。
* `levels`、`shm_levels` 是输出记录数，不是持续秒数。另报最小有效余量、共享内存峰值百分比。过期记录不纳入峰值。`event_increases` 只累计可比较快照间 max、oom、oom_kill 的非负增量，不包含首样本前历史，空对象表示没有可比较增量。
* `uid_peaks` 是每个 UID 原始 RSS（匿名 + 共享）峰值及所在序号、标记和当时的残差估计；`peak_growth_hints` 报同步增长窗口中最高平均原始增长率（字节/秒）。用 seq 回查原始 JSONL，不能据此认定超额或泄漏。
* 退出码 1 表示未收到计划末条或无有效全局读数，2 表示输入错误。退出码 0 不代表所有扫描完整或无告警。管道运行时建议 Bash 启用 `set -o pipefail`，同时检查观察器退出码。

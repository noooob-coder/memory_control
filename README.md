# Memory Guardian V2.1

面向共享 Linux 训练容器的主机内存**观察原型**。开发基线：[V2.1.md](V2.1.md)。

本版只有 `observe`，前台有限次运行，输出 JSON Lines，不安装服务、不写业务文件、不发信号、不修改 PAM/cgroup、不操作 GPU 或用户终端。**不是限额执行器，不能保证预留内存或防止 OOM。**

## 快速验证

在仓库根目录执行（Linux、Python 3.10+，仅标准库）：

```sh
/usr/bin/python3 -IBS test_observe.py -v
/usr/bin/python3 -IBS memguard.py observe
/usr/bin/python3 -IBS memguard.py observe --samples 56
```

默认只采样一次。56 次全局采样约 11 秒，并非输出 56 行。共用同一可见 cgroup v2 根、有限数字形式的 memory.max、swap 关闭、/proc 和 /dev/shm 可读为本版部署假设。账号范围是本地 /etc/passwd 中家目录位于 /user_mount/home/ 的非 root UID；修改账号后重启观察进程刷新。其他 UID 只作为残差背景计入。采样结果含 UID 和进程分组信息，请保存在管理员受控位置，勿提交到公开仓库。

* 子进程每 200 ms 采样，父进程通常每 2 秒更新用户，高压时目标 400 ms；风险切换与末次样本立即输出。进程间使用匿名非阻塞消息发送，输出堵塞时可能丢包；检查 seq、dropped、stale 和退出码。不是实时调度保证。
* 所有容量都是字节，growth_Bps 为字节/秒，时间戳 sampled_at 为 Unix 秒。effective_estimate 只是估计；tte_s 为 null 表示趋势不足，非无限安全。
* uid_stats 是按进程汇总的 RSS 分项，raw_flag=review 只表示需要核实；residual_hint 是保守估计，**不可当作 PSS**。uid_raw_delta 与 group_hints 也不能证明实际增量来自该用户或同一作业。missed 非零时不计算残差。
* shm.level 单独报告共享内存容量压力。fallback 为极危且无新鲜用户快照时的快速扫描提示，元组为 RSS 字节、PID、启动时钟刻度。不得将其直接用于发送信号。
* level=unknown、scan_error、stale、missed 均需要检查。采样缺失不是正常内存余量。生产守护、通知、特批和进程干预均不在本阶段。

未采集程序参数、环境变量、文件内容或 GPU 数据。启动时只在观察器自身的硬限制范围内尝试提升 NOFILE 软限制，退出不改变登录会话。测试通过模拟输入复核高压分支，不需要在训练节点上分配大量内存。

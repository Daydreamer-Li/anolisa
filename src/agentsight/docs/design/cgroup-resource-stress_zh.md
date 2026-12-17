# AgentSight cgroup 文件防护资源压测

[English](cgroup-resource-stress.md)

## 结论

普通 cgroup 文件防护在本次短时压力下保持拒绝行为、状态查询和工作进程重启恢复。8 个根、512 条有效规则、保留规则合计4096条（含历史代际）时，持有者与工作进程的 PSS 峰值约 **5.07 MiB**，RSS 合计约 **11.09 MiB**。达到容量后新增版本明确返回 capacity_exceeded，原策略不被撤销。

**审计不能按无丢失验收。** 高频拒绝下大量事件无法进入内核审计 ring，kernel_dropped 增加、audit_ready=false，缓存最多保留128项。文件读取仍全部拒绝，但不能依靠这128项记录恢复全部访问历史。

## 环境与方法

- 产品代码基线：ANOLISA个人分支feature/sight/cgroup-file-guard，已构建的Release产物对应206e96a78，cgroup代码基线e867836c1。
- Linux 5.10.134-19.2.an8.x86_64，共16个可用逻辑CPU；共享测试机，不是独占生产节点。
- 仅启动agentsight-enforcer持有者及工作子进程，启用cgroup-file-guard；旧PID后端为Mock，不启动trace、serve、Dashboard或LLM采集。
- 持有者仅BPF/PERFMON、NoNewPrivs=1。压测进程预设不限memlock，nofile=65535；不修改生产服务配置，不以此作为生产默认值或内存预分配。
- 每个场景使用新的隔离cgroup及合成文件。空闲采样10秒，压力场景持续30秒；每0.5秒读取两个进程的smaps_rollup及CPU ticks。
- 目标读取进程提前打开文件，循环执行1字节pread。每根一个压力进程，每进程读取该根的同一热点文件；64个策略文件不是均匀访问负载。
- 另设一个未登记根的相同文件读取对照，验证允许访问。压力进程和Python控制器不计入enforcer的RSS/PSS及CPU；目标进程CPU单列。
- pread每256次采样一次，最多保留4096个时延样本/进程；包含Python、计时及异常处理开销，不是纯内核钩子时延。查询时延是完整UDS get_binding往返，更新时延是完整apply往返。
- PSS按比例分摊共享页；RSS合计会重复计算共享页。数值为测试机快照，不是部署内存上限。

## 资源结果

单位MiB；稳态内存列取采样峰值。CPU按单核100%计，超过100%代表多个逻辑核。

| 场景 | 根/每根文件/版本数 | 有效/保留规则 | 压力进程 | PSS峰值 | RSS峰值 | enforcer平均CPU | 目标进程平均CPU |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| v1空闲 | 1/0/0 | 0/0 | 0 | 4.59 | 10.61 | 0.00% | — |
| v1单规则 | 1/1/1 | 1/1 | 1 | 4.72 | 10.74 | 0.13% | 99.05% |
| v1多根 | 8/64/1 | 512/512 | 8 | 4.78 | 10.80 | 0.26% | 791.67% |
| v1历史代际满容量 | 8/64/8 | 512/4096 | 8 | 5.07 | 11.09 | 0.26% | 788.12% |
| v2历史代际满容量 | 8/64/8 | 512/4096 | 8 | 5.06 | 11.08 | 0.33% | 787.48% |

最大场景有64个Binding版本记录、4096个保留文件引用，策略元数据序列化估算499584字节（约487.88 KiB）；持有者4162个FD。旧代际不会在更新时自动回收，因此不能无限更新。

持有者VmHWM约 **15.20 MiB**，反映启动/安装期间的历史RSS高水位，不是双进程同一时刻的总峰值。不能只用稳态PSS设置内存限制。

8个BPF map的bytes_memlock记账合计 **2392064字节（2.28 MiB）**，各场景相同。规则map采用NO_PREALLOC，按需条目分配不会由这一固定记账值完整体现；程序、links和内核文件引用也不在该值内。它不是全部内核物理开销，且ring映射页可能与RSS/PSS重叠，不能直接相加。

**enforcer低CPU不等于防护零CPU。** LSM在目标进程的系统调用上下文运行，相关消耗包含在目标进程CPU中；该列同时包含Python压测开销，不能当作单独的BPF增量开销。

## 吞吐与时延

吞吐是目标进程收到拒绝结果的速率，不是审计写入或持久化速率。

| 场景 | 读取拒绝次数/秒 | pread P50/P95/P99（μs） | 查询P95（ms） | apply P50/P95（ms） |
| --- | ---: | --- | ---: | --- |
| v1单规则 | 552191 | 1.82 / 1.91 / 2.73 | 2.44 | 26.35 / 26.35 |
| v1多根 | 3442452 | 2.16 / 3.44 / 4.16 | 1.21 | 33.85 / 40.53 |
| v1历史代际满容量 | 3267469 | 2.23 / 3.76 / 4.44 | 8.64 | 29.97 / 39.34 |
| v2历史代际满容量 | 3356189 | 2.17 / 3.62 / 4.44 | 9.22 | 30.02 / 41.13 |

单规则apply只有一个样本，其P95不能视为稳定分位数。其他apply样本来自依次安装各根/版本，不是并发更新压测；先安装完成，再进行30秒读取压力。

## 审计及行为核验

| 场景 | 总目标读取数 | kernel_dropped | 保留审计项 | malformed_events | audit_ready |
| --- | ---: | ---: | ---: | ---: | --- |
| v1单规则 | 16565760 | 16494810 | 128 | 0 | false |
| v1多根 | 103274496 | 103161497 | 128 | 0 | false |
| v1历史代际满容量 | 98024832 | 97915230 | 128 | 0 | false |
| v2历史代际满容量 | 100686592 | 100579913 | 128 | 0 | false |

- 所有目标pread返回EPERM；目标允许数和其他错误数均为0。非目标对照读取全部允许。
- 压力期间查询仍返回enforced、coverage_ready=true及正确代际；audit_ready=false不撤销执行规则。
- 两个满容量场景实际dump到4096条rules条目。下一版本返回capacity_exceeded（保留文件引用容量耗尽），全部8根仍保持原代际和enforced状态。
- 重启仅夹具自有的enforcer工作子进程后，全部8根状态/代际保持，首个目标再次实测拒绝；持有者未重启。
- 所有场景退出自有进程并卸载非pinned钩子，保留合成证据及空cgroup，未修改既有服务或全局pins。

## 复现

从src/agentsight执行；需要可创建隔离cgroup/namespace的测试机及已启用的BPF-LSM、可读BTF、Rust/libbpf构建依赖和bpftool。只在测试环境运行。

```bash
cargo build --release -p agentsight-enforcer --features cgroup-file-guard --locked --offline
python3.11 crates/agentsight-enforcer/tests/cgroup_resource_stress.py target/release/agentsight-enforcer
python3.11 crates/agentsight-enforcer/tests/cgroup_resource_stress.py target/release/agentsight-enforcer --v2
```

v1执行四个场景；--v2在私有mount namespace挂载统一层级，只对照满容量场景。脚本输出result.json位置。原始证据保留于测试机的sight-resource-stress-717bc0526921（v1）及sight-resource-stress-4f193f9a7a22（v2）目录，未上传大体积原始采样。

## 能力边界

本报告仅证明普通cgroup Release产物在上述热点pread、短时并发和历史代际容量场景中的行为，不证明长期无泄漏、生产SLO、全部系统调用/异步/已有映射覆盖、完整无丢失审计、整个持有者/sidecar退出连续性或Session隔离。实际ACS部署仍须独立验收。

压测后工作树出现未提交的Session隔离开发增量；本次未重编或混入这些增量，不能用本报告为它们背书。接口和普通范围见[对接契约](acs-cgroup-seccore-interface_zh.md)。

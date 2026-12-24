# Session 文件防护：单 Runtime 联调接口

> 内部联调评估稿：以 `feature/sight/session-single-runtime` 工作树上的 Sight 接口为准，不是已发布的接口。基线为 [#14892](https://github.com/agentic-os-org/ANOLISA/pull/14892) 的 `1fda98788`，叠加 [#14377](https://github.com/agentic-os-org/ANOLISA/pull/14377) 的 `f973a4202` cgroup 变更和 Session 集成改动。两条 PR 均为本地集成输入，不代表已合入上游。

**本接口仅用于单 Runtime 部署：每个 Agent 业务容器根 cgroup 的 `registration_id` 只绑定一次 Runtime 进程生命周期。** 一个 Runtime 可以承载多个 Session；普通 Shell 后代继承会话身份，不另登记。Sight 拒绝在同一登记下换绑另一个 Runtime，即使旧 Runtime 已退出。Runtime 重启须使用新的业务 cgroup 登记并重新交付 FD；本版不支持在原 cgroup 内重启后沿用旧登记，也不支持热切换进程。

Session 使用 #14377 的无挂载 cgroup 登记和文件视图。#14892 的独立 PID 树策略与它共存，用于原有 PID 路径；不把 PID 树 ID 当作会话身份，也不自动把 Session 授权绑定到 PID 树。

## 一个容器基线，多份会话授权

**多会话需要分别下发授权，但不需要创建多个容器 Binding。** 同一 Runtime 的 A、B 共用一个进程和一张线程表。SecCore 用同一个 `registration_id`，为 A 和 B 各发送一次 `session.apply`，每份授权有自己的 `authorization_id`、版本和期限。Sight 已支持这一接口；SecCore 需要把现有的容器基线下发与会话授权下发分开。

| 层级 | 当前接口及下发粒度 |
| --- | --- |
| 容器基线 | 沿用[容器防护接口](cgroup-file-protection-interface_zh.md)的 `apply_cgroup_file_policy`，每个已登记 cgroup 只允许一个活动容器 Binding。新增会话不替换基线，不用旧 PID 接口下发会话策略。 |
| 会话策略 | `session.apply` 一次只提交一个会话的完整黑名单，各会话独立更新、查询、撤销和过期。不接收 `grants`，不按会话自动隔离私有目录。 |
| 执行线程 | AW 只标记实际执行者。Sight 从已核验的进程实例选表，用表中的会话身份查规则。没有跨组件 Slot，也无需逐线程下发策略。会话授权不能放宽已生效的容器基线。 |

## 对接职责

| 参与方 | 对接职责 |
| --- | --- |
| AgentCore / Runtime | 每次创建会话时从可信侧生成唯一且不复用的 `session_key`（可用 UUID），同时交给 SecCore 和任务派发。排队或恢复的旧任务保留原值；同名会话重建时生成新值。Runtime 在首次私有访问前等待授权就绪并确认写表成功。 |
| SecCore | 按已登记实例和原始身份下发、更新、查询及撤销权限；向平台传递可对账的状态。不持有线程表或长期托管文件 FD。 |
| Sight Enforcer | 核验目标与文件视图、建表并持有、核验交付、安装和执行授权、记录拒绝事件。 |
| 可信启动器 / Adapter | 核对实例、命名空间和目标接收者，交付真实 Map FD，再返回接收确认。只转交，不另建一张 Map。 |
| AW | 使用实例专属 FD，按实际执行线程进入、恢复或清除标记；不写权限表，不从 `session.start/end` 自行授权或撤权。 |

## SecCore：控制面接口

沿用现有 Unix Stream socket，每连接一条以换行结束的 UTF-8 JSON 请求和一条响应，最大帧 1 MiB。外层 `protocol_version=5`；`cgroup` 参数没有内层 `version`。示例查询：

```json
{"protocol_version":5,"request_id":"00000000-0000-4000-8000-000000000001","command":{"command":"cgroup","params":{"operation":{"command":"session","params":{"command":"get_capabilities"}}}}}
```

响应校验 `request_id`、`result.Ok.response == "cgroup"`、`result.Ok.data.response == "session"`，再读取 `result.Ok.data.data` 内的 `{response,data}`。失败读 `result.Err.code/message`，不解析诊断文字。默认未启用时返回 `file_syscalls=false`、`shell_inheritance=false`，不能回退旧 PID 接口。启用后的能力位也不替代实例或授权回执。

| 会话操作 | `params` | 内层结果 |
| --- | --- | --- |
| `get_capabilities` | 省略 | `capabilities`：`carrier_abi`、`file_syscalls`、`shell_inheritance`、`gaps` |
| `register_instance` | `registration_id`、`instance_key` | `instance`：`registration_id`、`instance_key`、`carrier_abi`、`coverage_ready` |
| `admit_unconfigured` | `registration_id`、`session_key`、`authorization_id` | `policy`：首次确认无策略时安装空黑名单；已有记录则仅返回实际状态 |
| `apply` | 见下表 | `policy`：`request`、`deadline_ns`（有限期限为十进制字符串，随实例有效为 `null`）、`state`、`policy_committed`、`coverage_ready`、`gaps` |
| `get` | `authorization_id` | `policy` |
| `list` | `registration_id` | `policies`：该登记所绑定 Runtime 的授权记录，包括终态 |
| `revoke` | `authorization_id`、`expected_version` | `policy`：Sight 从授权记录找实例，成功时 `state=revoked` |
| `get_audit` | `after_sequence`（首轮为 0）、`limit`（1–64） | `audit`：拒绝事件、`next_sequence`、`oldest_sequence`、`history_lost`、`kernel_errors`、`read_errors`、`audit_ready`；历史有界 |

| `apply` 字段 | 当前候选约定 |
| --- | --- |
| `registration_id` | 单 Runtime 下发使用 `register_observed_cgroup_target` 返回的业务容器登记 UUID。Sight 查找该登记绑定的唯一 Runtime；不是 Pod UID、ECI/ECS 实例 ID，也不是裸 cgroup ID。 |
| `session_key` | 全新会话生命周期使用的唯一键，AW 与 SecCore 使用相同的 UTF-8 原值。拒绝纯空白、控制字符或超过 256 字节的值。 |
| `authorization_id` | 同一实例、同一会话键的稳定非零 UUID。撤销后不能重用键或授权 ID；同名重建用新键和新授权 ID。 |
| `expected_version`、`security_version` | 非负整数；首次期望版本为 0，新版本必须大于期望版本；更新的期望值匹配最后一次对账的版本。 |
| `lifetime`、`valid_until_ms` | 默认 `lifetime=deadline`，须传未来的 Unix 毫秒绝对期限；只有显式 `lifetime=instance` 才可省略期限，且不能同时传截止时间。相同请求重试不续期。 |
| `coverage_mode` | 只接受显式 `file_syscalls`，不自动降级 `full`。 |
| `file_protection_policy` | 可选，复用容器的 `version`、`topology_mode`、`targets` 结构，按会话禁止读、普通写或删除。`exact_file` 定位已核验的文件对象，`directory_tree` 支持例外。一次 Apply 完整替换黑名单；省略此字段或传 `targets: []` 都表示空黑名单。 |

**此分支只支持纯黑名单。** 已就绪会话在受管目录内，任一层命中禁止规则即拒绝；未命中时仍须通过 Linux 原有权限。未标记、未提交策略、更新失败、已撤销或已过期不等于空黑名单，在受管目录内拒绝访问。受管目录是配置信任的策略范围，不是按会话划分的私有目录。旧版携带 `grants` 的请求会被拒绝，SecCore 不应直接重试旧载荷。

`session.apply` 和 `session.list` 只用 `registration_id` 定位目标，不接受旧的 Runtime ID 字段。登记和策略回执也不返回 Runtime ID。审计事件用 `registration_id` 标识所属容器登记，无法关联时为 `null`。SecCore 无须保存或解析 Sight 的内部进程标识。

SecCore 不需要计算授权摘要；Sight 返回完整 `request` 供对账。重试须携带同一份请求。同一版本的授权内容发生变化时，Sight 拒绝覆盖。控制 socket 仅对可信控制端开放，授权 ID 不用于鉴权。

### 启动从未配置策略的会话

SecCore 不需要为了每次会话创建或结束而主动下发策略。可信启动编排应在首次受管目录访问前，根据权威策略源确认该会话是否有策略：有策略时等待 `session.apply` 返回就绪；只有确认无策略时，才经同一受保护的控制 socket 调用 `session.admit_unconfigured`。普通 Agent 不能调用此入口；策略源不可用、结论未确认或已有策略待安装时，可信启动编排也不得用此入口代替策略下发。启动编排须与策略写入方对齐启动和策略变更的顺序；Sight 无法判断尚未送达的策略，不会在内核查不到策略时自动放行。

首次准入使用 `registration_id`、`session_key` 和与 SecCore 共享的稳定 `authorization_id`，并要求 Runtime 已登记、就绪。Sight 通过现有安装链路提交空黑名单，回执的 `security_version` 为 `1`，有效期随实例。只有 `state=enforced`、`policy_committed=true`、`coverage_ready=true` 才可派发任务，容器禁止规则和 Linux 权限仍然生效。

重复确认同一会话只读回现有状态，不覆盖已经提交的黑名单、不恢复安装失败、过期或撤销的记录。身份不匹配时拒绝。SecCore 后续为该会话配置黑名单，应按同一 `authorization_id` 查询当前版本；若仍是首次准入的版本 `1`，就传 `expected_version=1` 和更高的 `security_version`。此候选分支实现 Sight 入口和本地夹具，真实启动编排仍需接入策略来源及上述确认流程，不需要改 AW 标记表 ABI。

### A、B 两个会话如何下发

1. **不挂载 cgroupfs，也不传递 cgroup 目录 FD。** 部署侧给 Sight 配置可信 Pod 和业务文件视图（`observed_kubernetes`），SecCore 用 `register_observed_cgroup_target` 登记同一 Pod 内的 cgroup v1 memory 容器根。按需要安装一份容器基线，再用返回的 `registration_id` 登记共享的 Runtime 实例。目标身份须由 Sight 在内核核验；核验失败不回退目录登记。业务文件视图独立于 cgroupfs，仍须由部署侧提供。

   启动器确认接收 Map 后，由 Runtime 访问允许的非私有文件，供内核观察实例；用同一组参数重试 `register_instance`，等实例的 `coverage_ready=true`。Sight 下发会话授权前会复核父登记；父登记已释放或目标已换代时拒绝。
2. SecCore 为 A、B 分别发送下列两条请求。示例假设 `/workspaces/a` 和 `/workspaces/b` 均已在可信实例配置中纳管，目录与实例 ID 都是示例值。发送时每条请求压成一行并以换行结束；示例的固定期限不是部署建议。

A：策略随实例有效，禁止读 `/workspaces/a/private.txt`；其他访问不新增会话限制。

```json
{
  "protocol_version": 5,
  "request_id": "00000000-0000-4000-8000-000000000002",
  "command": {"command": "cgroup", "params": {"operation": {"command": "session", "params": {
    "command": "apply", "params": {
      "registration_id": "00000000-0000-4000-8000-000000000010",
      "session_key": "example-session-a",
      "authorization_id": "00000000-0000-4000-8000-000000000011",
      "expected_version": 0,
      "security_version": 1,
      "lifetime": "instance",
      "coverage_mode": "file_syscalls",
      "file_protection_policy": {
        "version": 1,
        "topology_mode": "static_at_apply",
        "targets": [{
          "path": "/workspaces/a/private.txt",
          "kind": "exact_file",
          "protections": {"read": true, "ordinary_write": false, "delete": false},
          "exclusions": []
        }]
      }
    }
  }}}}
}
```

B：提交空黑名单，仍受容器基线和 Linux 权限约束。A 的禁止规则不影响 B。

```json
{
  "protocol_version": 5,
  "request_id": "00000000-0000-4000-8000-000000000003",
  "command": {"command": "cgroup", "params": {"operation": {"command": "session", "params": {
    "command": "apply", "params": {
      "registration_id": "00000000-0000-4000-8000-000000000010",
      "session_key": "example-session-b",
      "authorization_id": "00000000-0000-4000-8000-000000000012",
      "expected_version": 0,
      "security_version": 1,
      "valid_until_ms": 1893456000000,
      "coverage_mode": "file_syscalls"
    }
  }}}}
}
```

3. 分别确认各自的 `policy` 回执：只有 `state=enforced`、`policy_committed=true`、`coverage_ready=true` 且回执的 `request` 与预期授权匹配，才通知对应任务继续。A 成功、B 未就绪时，只能运行 A；实例就绪或 A 的成功回执都不是 B 的执行许可。
4. 更新 B 时沿用 B 的 `authorization_id`，把 `expected_version` 设为最后一次对账的版本，提交更高的 `security_version` 和 **B 的完整黑名单**，不是增量补丁。撤销 B 用 `session.revoke`，只传 B 的授权 ID 和当前版本；不调用 `detach_cgroup_file_policy`。后续 `session.list` 可按登记查看 A、B 的独立状态。

### SecCore 需要调整什么

- 容器基线继续走原接口；会话授权使用 `registration_id + session_key` 管理，不用容器 Binding 的版本替代会话版本。请先等待该登记上的 Runtime 就绪：没有绑定返回 `not_found`，未就绪不提交授权，已销毁或已释放的登记拒绝下发（`target_stale`）。另一个 Runtime 尝试使用同一登记会返回 `registration_conflict`，不会抢占旧绑定或选择最新进程。
- 超时、`commit_indeterminate` 或提交失败后先 `get` / `list`，不要另造授权 ID，也不要假定旧权限仍然有效。进入安装后失败时可推进已记录版本并保留 `blocked` 状态，避免该会话继续使用旧权限；不撤销其他会话。未撤权时提交完全相同的 `apply` 会查询当前状态；`revoked` 不可用更高版本复活，同名重建须用新 `session_key` 和新授权 ID。
- 对 `expired`、`degraded`、`blocked` 或 `revoked` 不发放执行许可。授权期限由内核检查，不依赖 SecCore 在线。父容器解除前先结束其依赖的会话；AW 不参与策略下发。

### 联调确认：接口复用、文件策略与权限回收

| 问题 | 首版约定 |
| --- | --- |
| 能否复用现有 Apply / Detach？ | 复用同一个 UDS、鉴权和按版本核对的做法。容器继续走 `apply_cgroup_file_policy` / `detach_cgroup_file_policy`，每个根仅一份活动 Binding；会话继续走 `session.apply` / `session.revoke`，不会替换容器 Binding，也不会影响其他会话。SecCore 可以在客户端统一封装，按对象类型分发。容器策略在新版本准备失败时保留旧策略；会话更新一旦使旧授权失效，后续安装失败也不会恢复旧权限。 |
| 能否复用现有文件策略？ | 复用规则结构、路径和对象核验。容器和当前会话的禁止规则叠加，任一层命中就拒绝。两层均未命中也不能绕过 Linux 自身权限。 |
| 如何让授权随实例有效？ | 显式传 `lifetime: instance`，不传截止时间。主动撤销与最后一个 Runtime 线程退出都会使授权失效，包括仍存活的后代。查询已销毁实例的授权返回 `revoked` 和 `session_instance_destroyed`，不接受重新授权；新实例须重新登记。未知状态不能当作已销毁。 |
| 清空后能否重新下发？ | **可以。** 用同一 `authorization_id` 提交更高版本和空黑名单，只清除会话级禁止，容器基线继续生效。后续可以再提交更高版本的完整黑名单，无需换表或重新标记。`session.revoke` 仍是终态；同名重建必须使用新 `session_key` 和新授权 ID。 |

目录例外仅抵消所属的 `directory_tree` 规则：`exact_entry` 匹配指定父目录中的名字，不放行该目录名下的后代；`directory_subtree` 匹配已核验的目录及其后代。其他规则的拒绝仍有效。目标和例外都必须在可信文件视图的已纳管目录内；不能跨挂载、跟随符号链接或跳过无法解析的规则。为避免移动对象改变判权结果，受影响的改名可能被拒绝，即使规则只禁止读。规则和授权共享同一版本及容量预算。

以 A 已生效的版本 1 为例：发送 `expected_version=1`、`security_version=2`，省略 `file_protection_policy` 或传空 `targets`，即可清除 A 的全部会话禁止规则。再发送 `expected_version=2`、`security_version=3` 和完整黑名单可重新限制访问。空黑名单返回 `enforced` 表示更新已生效，不意味着绕过容器基线或 Linux 权限。

恢复同一个 `session_key` 时，仍携带该键的排队任务和派生进程也会按新授权判权。请 AgentCore / Runtime 确认这一点；如果旧任务不能恢复，应用 `revoke` 并为新会话分配新键。清空或终止不表示可回收记录、撤销已获准的在途操作或清除已读数据。

## AW：线程载体 ABI v3（候选）

可信启动器向 Sight holder 提供已连接的私有 `AF_UNIX/SOCK_SEQPACKET` 启动通道，普通控制 socket 不传 FD。候选入口为 `AGENTSIGHT_SESSION_CONFIG` 和 `AGENTSIGHT_SESSION_BOOTSTRAP_FD`；配置含 `bootstrap_uid` 与 `instances`，每个实例证明含 `instance_key`、cgroup 身份、内核启动 ID、内核 TGID/启动纳秒、PID 命名空间及受管目录。普通客户端不能用自报 PID、宿主路径或 FD 数字替代证明。

Sight 通过 `SCM_RIGHTS` 发送一个真实 Map FD 和 JSON `[3,1024,64,instance_status]`。可信启动器核对目标实例及命名空间，转交给对应 Runtime；接收端确认可写映射后由启动器回传 `{registration_id,carrier_abi,map_id}`，不附带 FD。交付元数据与 ACK 使用同一个容器登记 ID，不另发进程 UUID；Sight 核对登记、ABI 和 Map ID。此处 JSON 字段变更要求启动器与 Sight 同步升级，线程表 ABI v3 不变。回执只确认交付；任务仍须等对应的策略就绪。ABI v3 的内存布局不变，但身份编码与 v2 不兼容；不识别 v3 的写表端必须拒绝使用。

**Agent 容器不需要 eBPF 权限。** Sight 在有权限的一侧创建带 `BPF_F_MMAPABLE` 的 ARRAY，并把这一张可写的标记表交给可信启动器，由启动器通过私有 Unix socket 将真实 FD 交给对应的 Runtime。Agent 容器无需 `CAP_BPF`、`CAP_SYS_ADMIN` 或打开 `bpf()`；也不挂载 bpffs 或 cgroupfs。规则表、程序、其他实例的标记表和策略控制 socket 不交给 Agent。

可信启动器在转交前校验接收者和实例归属，并从自己收到的 FD 核验 Map 类型、尺寸及 `map_id`。本地参考启动器读取自己的 `/proc/self/fdinfo/<fd>`；不要求 Agent 侧能访问 `fdinfo` 或调用 `BPF_OBJ_GET_INFO_BY_FD`。AW 从可信通道收 FD 后核对实例和 ABI，用 `mmap(PROT_READ | PROT_WRITE, MAP_SHARED)` 映射 64 KiB，再用内存原子操作写标，不调用 `BPF_MAP_UPDATE_ELEM`。AW 确认可写映射已建立后，启动器才向 Sight 回执。FD 应设为 close-on-exec，映射成功后可关闭原 FD；不要把 FD 或映射交给普通任务。若目标部署阻止 FD 接收或共享可写映射，实例不得报告就绪，也不以给 Agent 增权作为回退。

Map 有 1024 行，行长 64 字节，固定字段按本机字节序；当前候选实现仅启用 x86_64。用容器内 `gettid()` 取 `TID % 1024`，行号不是身份，必须用完整 `owner` 校验归属。两个不同实例即便本地线程号相同，也各写自己的表。

| 偏移 | 字段 | 语义 |
| ---: | --- | --- |
| 0 | `sequence: u64` | 0 未发布，奇数写入中，非零偶数发布完成。 |
| 8 | `owner: u64` | 容器本地 `TGID << 32 \| TID`。只认领空行；非本线程占有时拒绝进入工具。 |
| 16 | `identity_digest: [u8;32]` | 下述 SHA-256 原始字节，不是 hex 文本。 |
| 48 / 52 | `role: u32` / `state: u32` | 两者均为 1 才是有效工具标记，清空状态为 0。 |
| 56 | `reserved: u64` | 必须为 0。 |

编码：对 `agentsight/session-carrier/v3` 的 ASCII 字节、单个 `NUL`、任务原始 `session_key` 的 UTF-8 字节依次拼接，取 SHA-256。无需传渠道或代次；不要截断、规范化或在恢复旧任务时换成新键。

测试向量：`a` → `5dacff4e83e89fd25a28950a1d0264079d74fb55b466e48631571c805a7e0525`。

写入需要原子认领、按顺序发布奇数、写内容、发布偶数。Sight 仅接受前后相同的非零偶数且完整 owner 匹配的记录。退出或挂起时恢复外层标记，没有外层则先清空状态、再释放 owner；换线程必须在实际 I/O 前重新打标，恢复失败不继续执行。参考写表器 `tests/session_native_live.py` 用于联调，不是 AW 的生产实现。Shell 由 AW 标记实际创建线程、Sight 继承创建时的原身份；常驻服务代执行不属于该继承链。

## 本地复验

在 `src/agentsight` 下，使用支持并启用 BPF LSM 的 Linux 5.10 x86_64 测试机。测试驱动需要可创建合成 cgroup v1 和独立 PID 命名空间，以及加载 BPF 的权限；`session_holder_live.py` 通过 `libseccomp.so.2` 让模拟 Agent 在非 root、零有效能力且禁止 `bpf()` 的条件下接收和写入标记表。不在生产实例上运行。以下两个测试分别覆盖文件判权和完整本地交付路径，使用合成数据和参考写表器，不调用 AW 或 SecCore 生产服务。

```bash
export CARGO_TARGET_DIR="$PWD/../../target/session-validation"
cargo build --locked --offline -p agentsight-enforcer --bin agentsight-enforcer --example session_harness --no-default-features --features mock-backend,cgroup-session-guard
python3.11 crates/agentsight-enforcer/tests/session_native_live.py "$CARGO_TARGET_DIR/debug/examples/session_harness"
python3.11 crates/agentsight-enforcer/tests/session_holder_live.py "$CARGO_TARGET_DIR/debug/examples/session_harness" "$CARGO_TARGET_DIR/debug/agentsight-enforcer"
```

测试结束时输出结果 JSON 的本地路径；只有全部断言通过且进程以 0 退出才算通过。

## 已验证与请评估的边界

- **已本地验证**：Linux 5.10 x86_64 / cgroup v1。在 Sight 持有进程不挂载 cgroupfs、模拟 Agent 为非 root 且 `bpf()` 被 seccomp 拒绝时，holder 夹具通过实际控制 socket 验证了目标登记、FD 交付、共享映射写标、A/B 同线程切换、容器基线优先、worker 更换后持续执行和审计、未提交策略不等于空黑名单、A/B 没有隐式目录隔离、用空黑名单清除会话级禁止但保留容器级禁止、用更高版本重新下发黑名单且不影响另一个会话、拒绝迟到的撤销请求、真正撤销后拒绝重授，以及父登记释放后拒绝新下发。本地还验证了精确文件的读、写、删除拒绝，目录例外不覆盖其他规则，受限制的文件不能通过改名移入例外子树；主线程先退出时其他线程仍可访问，最后一个线程退出后仍存活的后代失权，随后允许解除父范围。另用内核组件夹具回归同号线程、线程池、Shell 后代、漏标/半写及有限期限到期。
- **请 AW 和平台确认**：由可信派发侧生成不复用的 `session_key`，AW 按 ABI v3 在实际 I/O 线程使用原值打标。确认首次初始化、线程池、异步任务和异常清理的接入点，以及启动器 FD 交付和首个任务的就绪通知。
- **请 SecCore 评估**：登记、版本和撤权对账，以及空黑名单的提交时机。已纳管路径缺少有效会话状态时拒绝；范围外不应用会话规则，仍受容器基线与 Linux 权限约束。受管目录配置固定，不自动热接入新 Runtime 证明，不承诺无限历史或自动回收。
- **尚未验证或不在本阶段**：真实 AW/SecCore 产品链路、目标 ACS 文件钩子生效、全部异步/外部服务、完整已有 mmap 防护、整个 holder/sidecar 退出恢复。旧 FD 可写不等于新执行器仍读该表；holder 丢失后需由平台先停止受影响任务，重新登记和交付再开放。本方案信任 Runtime 和 AW，不防御同进程任意代码篡改线程表，也不保证同进程共享内存或已读数据隔离。生产开关保持关闭，直到真实联调验收。

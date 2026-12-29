# Session 文件防护三方对接协议

同一业务容器里的一个 AW Runtime 可以承载多个会话。**ActPlane 的持有进程（holder）通过 Unix socket 直接向 AW 交付线程标记表的文件描述符（FD），整个 Runtime 只领取一次，无需独立启动器。** 业务侧给出会话 ID，AW 标记实际执行线程，SecCore 按需给每个会话下发文件禁止规则。

> 本文是接口预览。示例对应 [ActPlane 代码 976a017f91](https://github.com/Daydreamer-Li/anolisa/tree/976a017f918aa6a570d17863f8d2b7a49341f87c/src/agentsight)（[PR #17402](https://github.com/agentic-os-org/ANOLISA/pull/17402)）与 [AW SDK d87717a3e3](https://github.com/agentic-os-org/ANOLISA/tree/d87717a3e3472343be104f551e49719e1b7a74cb/src/aw/sdk)。本分支仅同步说明，复验请取上述版本的代码。

## 启用开关与旧版升级

**已有 Session 预览部署升级时，请在 ActPlane holder 上显式设置 `AGENTSIGHT_SESSION_ENABLED=1`。** 仅沿用旧版的配置路径或预连接 FD 会让会话防护保持关闭。只使用 PID 或 cgroup 基线防护的部署无需改动。

| holder 的 `AGENTSIGHT_SESSION_ENABLED` | 启动行为 |
| --- | --- |
| 未设置、空字符串、`0`、`false` | 默认关闭 Session。若统一注入了 `AGENTSIGHT_SESSION_CONFIG` 或 `AGENTSIGHT_SESSION_BOOTSTRAP_FD`，记录警告并忽略这两项。原有 PID 和 cgroup 配置仍分别校验 |
| `1`、`true` | 开启 Session。要求构建包含 `cgroup-session-guard`，并提供有效的容器和会话配置。条件不满足时启动失败，不回退到仅提供 PID 防护的服务 |
| 其他非空值 | 开关值无效，拒绝启动。布尔值使用小写 |

开关由部署方在启动时设置。AW 和 SecCore 无需传递这个开关，Unix socket 报文、控制协议 v5 和载体 ABI v3 均不变。升级时先暂停受保护任务，更新 holder 启动配置并重启，再按下方时序重新登记、交付 FD、恢复策略和确认就绪。

## 三方职责与标识

1. **会话键。** 业务侧传入的 `session_id` 唯一标识一次会话且符合格式时，直接用作 `session_key`。AW 和 SecCore 使用完全相同的 UTF-8 原值。若业务 ID 会复用，双方先约定每次新建会话使用的新键。
2. **进程身份。** 部署方必须能证明哪个 Runtime 有权领表。业务 ID、UID 和容器内 PID 单独都不足以证明这一点。每个业务容器根 cgroup 的 `registration_id` 只绑定一个 Runtime 进程生命周期。普通 Shell 后代继承创建时的身份，无需另登记。
3. **隔离范围。** Session 规则只增加禁止项。A 禁止读取某文件，B 不会自动获得相反的规则。若要让 A、B 互相不可读，须给双方分别下发相应的禁止规则。有效标记但无会话策略时，容器基线和 Linux 权限仍然生效。

| 谁连接谁 | Unix socket | 谁发首包 | 用途 |
| --- | --- | --- | --- |
| SecCore → ActPlane 控制服务 | `SOCK_STREAM`，默认 `/run/agentsight/enforcer.sock`，通过 `AGENTSIGHT_ENFORCER_SOCKET` 配置 | SecCore | 登记、策略、回执、审计。只向可信控制端开放 |
| AW Runtime → ActPlane holder | `SOCK_SEQPACKET`，AW 默认 `/run/agent-sec-core/carrier.sock` | holder | 交付一张 Map 的 FD，AW 在同一连接确认。这里不传业务会话 ID 或策略 |

### AW 与 SecCore 如何对齐会话

业务侧将同一次会话的键交给 AW 和 SecCore。双方需约定如何在任务派发流程中传递会话键和就绪结果。本文中的两条 socket 都由 ActPlane 提供，未定义新的 AW ↔ SecCore RPC。业务侧只需传入会话 ID 的前提是该 ID 满足下表约束，且部署方已单独提供可信进程证明。

| 标识 | 谁提供 | 谁使用，以及何时变化 |
| --- | --- | --- |
| `session_key` | 业务侧或双方共用的会话管理服务 | AW 在工具调用时写入其摘要，SecCore 在 `apply` 中传原文。非空白 UTF-8 字符串，最多 256 字节，不含控制字符。禁止对原值做裁剪或规范化。会话重建时换新键 |
| `registration_id` | ActPlane 登记业务容器后返回 | SecCore 保存该 UUID。AW 可校验 FD 对应的登记。容器换代时使用新值 |
| `instance_key` | 可信部署方为一个 Runtime 进程生命周期分配 | ActPlane 通过该 UUID 查进程证明，SecCore 用它登记，AW 可核对。进程重建时换新值 |
| `aw_instance_id` / `awInstanceId` | AW | SDK 本地核验任务所属的 AW 实例，不作为控制协议参数 |
| `authorization_id` | SecCore | 每份会话授权一个非零 UUID，更新、查询、撤销沿用。AW 无需保存 |
| `request_id` | SecCore | 每次请求一个 UUID，由 ActPlane 原样回传。业务重试靠授权内容和版本对账 |

## 从启动到第一次工具调用

部署方先启动受信的 Runtime，暂停任务派发，取得进程证明和业务文件视图，再配置并启动 holder。图中的“派发方”表示业务调度逻辑。它与 AW、SecCore 的连线说明需要同步的信息，不指定传输方式。

```mermaid
sequenceDiagram
    participant D as 派发方
    participant S as SecCore
    participant P as ActPlane
    participant W as AW Runtime
    S->>P: get_capabilities
    P-->>S: carrier_abi, file_syscalls, shell_inheritance, gaps
    S->>P: register_observed_cgroup_target
    P-->>S: registration_id
    opt 需要容器基线
        S->>P: apply_cgroup_file_policy
        P-->>S: 确认容器基线生效
    end
    S->>P: register_instance(registration_id, instance_key)
    P-->>S: coverage_ready=false
    S-->>D: 可以通知 AW 领表
    D->>W: 初始化写入器
    W->>P: connect 到 carrier.sock
    P-->>W: SCM_RIGHTS 交付一个 FD 和 ABI v3 元数据
    W->>P: 映射成功，发送 ACK
    W->>W: 访问一次受管目录外的普通文件
    loop 限时等待内核观察实例
        S->>P: 用相同的两个 UUID 重查 register_instance
        P-->>S: coverage_ready
    end
    Note over S,W: 实例就绪后才能继续，超时保持暂停
    D->>S: 本次会话的 session_key 和策略需求
    opt 会话有额外禁止规则
        S->>P: apply 完整策略
        P-->>S: policy 回执
        S->>S: 核对原请求、状态和就绪字段
    end
    S-->>D: 确认该会话可派发
    D->>W: 任务和同一个 session_key
    W->>W: 实际执行线程写标、调用工具、恢复或清空
```

**三个就绪条件要分开判断。** 首次登记后先让 AW 领表，再等实例就绪。SDK 返回只说明接收方完成映射并发出了确认。控制面分别确认实例和各自的策略，才能派发需要防护的任务。

## AW ↔ ActPlane 的 FD 交付协议

### AW 直接接收 FD

使用[主干原生 SDK](https://github.com/agentic-os-org/ANOLISA/blob/d87717a3e3472343be104f551e49719e1b7a74cb/docs/developer-guide/zh/aw/deployment/native-sdk.md#L740-L823)。下列两种写法任选其一。示例中的 `task` 是已确认的 AW 任务，`operation` 是同步工具函数。`aw_id` 或 `awId` 供 SDK 在本地核对任务实例，不能代替登记 UUID。已知 `registration_id` 和 `instance_key` 时，建议像示例一样传给 SDK 核对，两项均可选。

**Python**

```python
from aw_sdk.sight_session_writer import SightSessionWriter

writer = SightSessionWriter.connect(
    peer_uid=holder_uid,
    aw_instance_id=aw_id,
    registration_id=registration_id,
    instance_key=instance_key,
)

# Run only after the control plane confirms readiness.
result = writer.run_tool_sync(task, session_key, operation)
```

**Node.js 22 及以上**，需要已构建的原生扩展。

```js
import { connectSightSessionWriterSync } from "@anolisa/aw-sdk/tid-carrier";

const writer = connectSightSessionWriterSync({
  peerUid: holderUid,
  awInstanceId: awId,
  registrationId,
  instanceKey,
});

// Run only after the control plane confirms readiness.
const result = writer.runToolSync(task, sessionKey, operation);
```

连接路径依次取显式绝对路径（Python 首个位置参数、Node.js 的 `socketPath`）、`AW_SIGHT_CARRIER_SOCKET`、SDK 默认路径。接收超时默认 1000 毫秒，`timeout_ms` 或 `timeoutMs` 可设置为 1–60000 毫秒。一个 Runtime 复用一个写入器。停机时先停止派发，等待在途调用结束，再执行 `writer.close()`。

### 载体 socket 报文

AW 先核对服务端 UID，随后等待首包。holder 在已接受的 socket 上查询 `SO_PEERCRED`，通过内核钩子核验连接进程、启动时间、PID namespace 和 cgroup 域，再检查登记存活性、Map ID 与布局。每个登记同一时刻只允许一次交付，确认后拒绝再次领取。

holder 用 `SCM_RIGHTS` 在一个报文中发送 **一个 FD** 和以下 UTF-8 JSON 数组。SDK 接受的正文上限为 4096 字节。三个数字依次为 ABI 版本、行数和每行字节数。这里按报文分界，无需添加控制协议的换行符。

```text
[3,1024,64,{"registration_id":"00000000-0000-4000-8000-000000000010","instance_key":"00000000-0000-4000-8000-000000000020","coverage_ready":false,"carrier_abi":3}]
```

SDK 在映射成功后通过同一连接回传一条独立的 JSON 报文（ACK），随后关闭连接和收到的 FD，保留映射。直连确认不附带 FD、`map_id` 或其他字段。

```text
{"registration_id":"00000000-0000-4000-8000-000000000010","carrier_abi":3}
```

holder 发出首包后等待确认的期限为 2 秒。收到确认时会再次核对连接身份、登记和实际 Map。SDK 超时、确认失败或结果不明时暂停派发，先通过控制面复查实例状态。

### AW 的调用边界与错误处理

- `task` 必须是该 AW 实例已接纳且仍然有效的任务。调度方把同一份可信 `session_key` 交给 SDK，避免让工具自己选择身份。示例 A 的调用参数是字符串 `example-session-a`，不传 UUID 或摘要。
- 同步入口只包围本线程上的同步操作。线程池在实际执行线程上进入和退出，不能仅在提交任务的线程标记。不要用同步入口包装返回 Promise 或协程的函数。创建 Shell 时在创建线程上保留标记。
- 领取、映射、写标、槽位冲突或恢复失败时停止对应任务，禁止无标记重试。已确认过交付的进程若丢失映射，应停止派发并重建登记，不能靠重复连接恢复。

两套 SDK 中常见的错误包括 `tid_carrier_binding_mismatch`（任务、实例或对端身份不符）、`tid_carrier_invalid_abi`（布局不兼容）、`tid_carrier_slot_collision`（线程槽位冲突）、`tid_carrier_publication_failed`（发布失败）。这些错误由 AW 本地处理，控制面的 `result.Err` 不会代传。

## SecCore ↔ ActPlane 的控制协议 v5

沿用现有 Unix Stream socket，每连接一条以换行结束的 UTF-8 JSON 请求和一条响应，最大帧 1 MiB。外层 `protocol_version=5`。`cgroup` 参数没有内层 `version`。每次发送前将示例压成单行，并在末尾追加一个 LF。先查询能力。

```json
{"protocol_version":5,"request_id":"00000000-0000-4000-8000-000000000001","command":{"command":"cgroup","params":{"operation":{"command":"session","params":{"command":"get_capabilities"}}}}}
```

响应校验 `protocol_version=5`、`request_id`、`result.Ok.response == "cgroup"`、`result.Ok.data.response == "session"`，再读取 `result.Ok.data.data` 内的 `{response,data}`。失败读 `result.Err.code/message`，不解析诊断文字。守护进程的 `health` 成功只说明后端可用。SecCore 还需确认此查询返回 `response=capabilities`，并读取对应的 `data`。

| cgroup holder 的会话能力回执 | SecCore 与 AW 的动作 |
| --- | --- |
| `file_syscalls=false`、`shell_inheritance=false`，`gaps` 包含 `session_execution_disabled` | Session 关闭。其他会话命令返回 `unsupported_environment`。需要会话隔离的任务继续暂停，检查 holder 的开关和构建特性。普通 cgroup 基线仍独立生效 |
| `carrier_abi=3`、`file_syscalls=true`、`shell_inheritance=true` | 可开始实例登记。SecCore 仍需等实例就绪，并对有策略的会话逐一核对策略回执后再允许 AW 执行 |

能力查询失败或能力不满足任务要求时，不得通过旧 PID 接口代替会话隔离。

### 登记业务容器和 Runtime

先按 [cgroup 文件防护接口 §4.1](cgroup-file-protection-interface_zh.md) 调用 `register_observed_cgroup_target`，该命令直接放在 `command.params.operation`，不套 `session`。提供同一次观测的 `kernel_boot_id`、`hierarchy=v1_memory`、十进制字符串 `cgroup_id`、整数 `root_level`，以及 `additional_attributes.kubernetes` 下的 `pod_uid` 和完整 `container_id`。核对 `result.Ok.data.response=registered` 后读取 `result.Ok.data.data.registration_id`。容器基线沿用 `apply_cgroup_file_policy` 和 `detach_cgroup_file_policy`，与会话授权分别管理版本。

以下是用返回的登记和可信部署方提供的实例键发送的完整请求。

```text
{"protocol_version":5,"request_id":"00000000-0000-4000-8000-000000000004","command":{"command":"cgroup","params":{"operation":{"command":"session","params":{"command":"register_instance","params":{"registration_id":"00000000-0000-4000-8000-000000000010","instance_key":"00000000-0000-4000-8000-000000000020"}}}}}}
```

首次直连登记成功时的响应如下。此时允许 AW 领表，任务仍需等待。之后换新 `request_id`、用同一对 UUID 重查，校验回显的两个 UUID 和 `carrier_abi=3`，直到 `result.Ok.data.data.data.coverage_ready=true`。

```text
{"protocol_version":5,"request_id":"00000000-0000-4000-8000-000000000004","result":{"Ok":{"response":"cgroup","data":{"response":"session","data":{"response":"instance","data":{"registration_id":"00000000-0000-4000-8000-000000000010","instance_key":"00000000-0000-4000-8000-000000000020","carrier_abi":3,"coverage_ready":false}}}}}}
```

### 会话命令和字段

下表中的命令放在 `command.params.operation.params.command`，参数放在同级 `params`，成功结果的类型由 `result.Ok.data.data.response` 指定。未定义的字段不要发送。

| 会话操作 | `params` | 内层结果 |
| --- | --- | --- |
| `get_capabilities` | 省略 | `capabilities`：`carrier_abi`、`file_syscalls`、`shell_inheritance`、`gaps` |
| `register_instance` | `registration_id`、`instance_key` | `instance`：`registration_id`、`instance_key`、`carrier_abi`、`coverage_ready` |
| `apply` | 见下表 | `policy`：`request`、`deadline_ns`（有限期限为十进制字符串，随实例有效为 `null`）、`state`、`policy_committed`、`coverage_ready`、`gaps` |
| `get` | `authorization_id` | `policy` |
| `list` | `registration_id` | `policies`：该登记所绑定 Runtime 的授权记录，包括终态 |
| `revoke` | `authorization_id`、`expected_version` | `policy`：ActPlane 从授权记录找实例，成功时 `state=revoked` |
| `get_audit` | `after_sequence`（首轮为 0）、`limit`（1–64） | `audit`：拒绝事件、`next_sequence`、`oldest_sequence`、`history_lost`、`kernel_errors`、`read_errors`、`audit_ready`。历史有界 |

| `apply` 字段 | 字段约定 |
| --- | --- |
| `registration_id` | 单 Runtime 下发使用 `register_observed_cgroup_target` 返回的业务容器登记 UUID。ActPlane 查找该登记绑定的唯一 Runtime。此字段只接受登记 UUID。 |
| `session_key` | 全新会话生命周期使用的唯一键，AW 与 SecCore 使用相同的 UTF-8 原值。拒绝纯空白、控制字符或超过 256 字节的值。 |
| `authorization_id` | 同一实例、同一会话键的稳定非零 UUID。撤销后不能重用键或授权 ID。同名重建用新键和新授权 ID。 |
| `expected_version`、`security_version` | JSON 非负整数（u64），首次期望版本为 0，新版本必须大于期望版本。更新的期望值匹配最后一次对账的版本。 |
| `lifetime`、`valid_until_ms` | 默认 `lifetime=deadline`，须传未来的 Unix 毫秒绝对期限。只有显式 `lifetime=instance` 才可省略期限，且不能同时传截止时间。相同请求重试不续期。 |
| `coverage_mode` | 只接受显式 `file_syscalls`，不自动降级 `full`。 |
| `file_protection_policy` | 可选，复用容器的 `version`、`topology_mode`、`targets` 结构，按会话禁止读、普通写或删除。`exact_file` 定位已核验的文件对象，`directory_tree` 支持例外。一次 Apply 完整替换黑名单。省略此字段或传 `targets: []` 都表示空黑名单。 |

**会话策略使用黑名单。** 有效标记的会话在受管目录内，任一层命中禁止规则即拒绝。未命中仍须通过 Linux 原有权限。未标记、标记异常、Runtime 生命周期失效，以及已经记录的策略安装失败、撤销或过期，都不按无策略放行。受管目录不是按会话划分的私有目录。旧版携带 `grants` 的请求会被拒绝。

`session.apply` 和 `session.list` 只用 `registration_id` 定位目标，不接受旧的 Runtime ID 字段。登记和策略回执也不返回 Runtime ID。审计事件用 `registration_id` 标识所属容器登记，无法关联时为 `null`。SecCore 无须保存或解析 ActPlane 的内部进程标识。

SecCore 不需要计算授权摘要。ActPlane 返回完整 `request` 供对账。重试须携带同一份请求。同一版本的授权内容发生变化时，ActPlane 拒绝覆盖。控制 socket 仅对可信控制端开放，授权 ID 不用于鉴权。

### 无策略会话与首次提交

Runtime 的 `coverage_ready=true` 后，有效会话标记查不到策略记录时，仅受 Cgroup 基线和 Linux 权限约束。不调用 `admit_unconfigured`，也不用下发空黑名单或预留策略版本。SecCore 只在确有策略要提交时调用 `session.apply`。新会话首次提交仍传 `expected_version=0`。

Session 黑名单以 ActPlane 在内核成功提交为生效点。SecCore 已配置但还没送达的第一份策略，此时不会限制访问。有额外禁止规则的会话必须等待 `state=enforced`、`policy_committed=true`、`coverage_ready=true`。ActPlane 进入安装阶段时先写入阻断状态。失败后该记录继续拒绝，不能当成无策略。协议或版本校验拒绝的请求不进入安装阶段。若容量耗尽或无法写入阻断记录，ActPlane 会尝试关闭该 Runtime 的无记录放行，不移除已有策略。关闭结果不确定时返回 `commit_indeterminate`，不要继续派发受影响的任务。

### A、B 两个会话如何下发

示例假设受管目录包含 `/workspaces/a` 和 `/workspaces/b`。B 没有额外限制时可以省略第二次下发。B 的示例仅用于演示空黑名单和有限期限，实际请求需替换为未来的 Unix 毫秒时间。

A：策略随实例有效，禁止读 `/workspaces/a/private.txt`。其他访问不新增会话限制。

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

### 确认、更新与撤销

A 生效后的成功载荷如下，仅展示 `result.Ok.data.data`。SecCore 应比对返回的完整 `request`，按字段语义比较，包括默认的 `lifetime=deadline` 在回显中可省略。只有 `enforced` 且两个布尔值都为真才通知 AW 执行 A。B 如果也提交了策略，必须独立确认。即使成功，也要检查 `gaps` 是否超出业务可接受的范围。

```text
{
  "response": "policy",
  "data": {
    "request": {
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
        "targets": [
          {
            "path": "/workspaces/a/private.txt",
            "kind": "exact_file",
            "protections": {
              "read": true,
              "ordinary_write": false,
              "delete": false
            },
            "exclusions": []
          }
        ]
      }
    },
    "deadline_ns": null,
    "state": "enforced",
    "policy_committed": true,
    "coverage_ready": true,
    "gaps": [
      "candidate_abi_not_product_integration",
      "existing_memory_mappings_outside_scope",
      "asynchronous_io_outside_scope",
      "whole_sidecar_recovery_unavailable"
    ]
  }
}
```

以 A 已生效的版本 1 为例：发送 `expected_version=1`、`security_version=2`，省略 `file_protection_policy` 或传空 `targets`，即可清除 A 的全部会话禁止规则。再发送 `expected_version=2`、`security_version=3` 和完整黑名单可重新限制访问。空黑名单返回 `enforced` 表示更新已生效，不意味着绕过容器基线或 Linux 权限。

更新同一个 `session_key` 的策略时，仍携带该键的排队任务和派生进程也会按新策略判定。如果旧任务不能恢复，应使用 `revoke` 并以新会话键重新下发。清空或终止不表示可回收记录、撤销已获准的在途操作或清除已读数据。

以下四条各自替换登记示例中的 `command.params.operation.params`。假设 A 仍在版本 1，先查单条、再查登记下全部授权、按版本撤销 A，最后读取拒绝审计。每个请求单独建立连接。

```text
{"command":"get","params":{"authorization_id":"00000000-0000-4000-8000-000000000011"}}
```

```text
{"command":"list","params":{"registration_id":"00000000-0000-4000-8000-000000000010"}}
```

```text
{"command":"revoke","params":{"authorization_id":"00000000-0000-4000-8000-000000000011","expected_version":1}}
```

```text
{"command":"get_audit","params":{"after_sequence":0,"limit":64}}
```

- 撤销后核对 `state=revoked`。撤销只影响 A，同一授权或会话键不能重新激活。先停止派发、结束依赖父登记的会话，再解除容器策略和释放登记。
- `get_audit` 按返回的 `next_sequence` 续读，最近保留 128 条拒绝事件。出现 `history_lost` 时记录缺口并核对 `oldest_sequence`。检查 `audit_ready`、`read_errors` 和 `kernel_errors`，不要把审计异常解释为策略未生效，也不能把空页当成所有访问都获准。
- 事件使用发生时的 `security_version`，时间戳 `timestamp_ns` 为十进制字符串。无法关联时 `registration_id`、`authorization_id`、`session_key` 可能为空。完整字段见[控制协议类型](https://github.com/Daydreamer-Li/anolisa/blob/976a017f918aa6a570d17863f8d2b7a49341f87c/src/agentsight/crates/enforcement-protocol/src/session_control.rs)。

### 失败时由谁处理

| 观察到的结果 | 对接方动作 |
| --- | --- |
| AW 未收到合法 FD、ACK 发送失败或结果不明 | AW 停止派发，SecCore 重查实例。无可用映射时，即使实例状态已就绪也不能执行 |
| `invalid_request`、`unsupported_environment` | SecCore 核对字段、ABI、能力与实例就绪状态。禁止降级到 PID 接口 |
| `not_found`、`target_stale`、`registration_conflict` | 按当前操作核对授权和登记。一个登记只能绑定一个 Runtime 生命周期。容器换代重新登记，禁止抢占旧绑定 |
| `binding_conflict`、`generation_conflict` | SecCore 查询现有授权、会话键和版本。更新沿用原授权 ID、使用已确认的版本作 `expected_version`，提升 `security_version` 并提交完整策略 |
| 超时、`commit_indeterminate` 或安装失败 | 停止受影响任务，用 `get` 或 `list` 对账。安装失败时新版本可能已记录为 `blocked`。禁止假定旧权限有效或另造授权 ID 重试 |
| `capacity_exceeded` | 当前上限为 64 个实例、合计 256 条授权、每实例 64 条、策略元数据合计 512 KiB。终态记录仍占用容量，不能靠撤销腾出配额 |
| `blocked`、`expired`、`degraded`、`revoked` 或 `coverage_ready=false` | SecCore 不通知派发方执行。核对实例、期限、版本和 `gaps`。有期限的授权由内核检查到期，即使 SecCore 离线也会失效 |

## 附录一　AW 线程标记表 ABI v3

接入时复用 AW SDK。以下内容供核对 SDK 与 ActPlane 的二进制协议。

**Agent 容器不需要 eBPF 权限。** ActPlane 在有权限的一侧创建带 `BPF_F_MMAPABLE` 的 ARRAY。AW 核对登记与 ABI 后，用 `mmap(PROT_READ | PROT_WRITE, MAP_SHARED)` 映射 64 KiB，再用内存原子操作写标，无需调用 `bpf()`、读取 Map 的 `fdinfo` 或挂载 bpffs、cgroupfs。规则表、其他实例的标记表和策略控制 socket 不交给 Agent。交付的 FD 应设为 close-on-exec，映射成功后可关闭原 FD。不要把 FD 或映射交给普通任务。映射失败不得报告就绪，不以增加 Agent 权限作为回退。ABI v3 的身份编码与 v2 不兼容。

Map 有 1024 行，行长 64 字节，固定字段按本机字节序。当前实现仅启用 x86_64。用容器内 `gettid()` 取 `TID % 1024`，行号不是身份，必须用完整 `owner` 校验归属。两个不同实例即便本地线程号相同，也各写自己的表。

| 偏移 | 字段 | 语义 |
| ---: | --- | --- |
| 0 | `sequence: u64` | 0 未发布，奇数写入中，非零偶数发布完成。 |
| 8 | `owner: u64` | 容器本地 `TGID << 32 \| TID`。只认领空行。非本线程占有时拒绝进入工具。 |
| 16 | `identity_digest: [u8;32]` | 下述 SHA-256 原始字节，不是 hex 文本。 |
| 48 / 52 | `role: u32` / `state: u32` | 两者均为 1 才是有效工具标记，清空状态为 0。 |
| 56 | `reserved: u64` | 必须为 0。 |

编码时，对 `agentsight/session-carrier/v3` 的 ASCII 字节、单个 `NUL`、任务原始 `session_key` 的 UTF-8 字节依次拼接，取 SHA-256。无需传渠道或代次。不要截断、规范化或在恢复旧任务时换成新键。

测试向量为 `a` → `5dacff4e83e89fd25a28950a1d0264079d74fb55b466e48631571c805a7e0525`。

写入需要原子认领、按顺序发布奇数、写内容、发布偶数。ActPlane 仅接受前后相同的非零偶数且完整 owner 匹配的记录。退出或挂起时恢复外层标记，没有外层则先清空状态、再释放 owner。换线程必须在实际 I/O 前重新打标，恢复失败不继续执行。Shell 由 AW 标记实际创建线程、ActPlane 继承创建时的原身份。常驻服务代执行不属于该继承链。

## 附录二　部署和验证边界

### 部署方提供的配置

在上述 ActPlane 源码的 `src/agentsight` 目录构建含 PID 后端和 Session 功能的 enforcer。

```bash
cargo build --release --locked -p agentsight-enforcer --bin agentsight-enforcer \
  --no-default-features --features actplane,cgroup-session-guard
```

直连模式下，以下是 holder 进程的环境变量示例。将两个文件路径替换为实际的私有配置路径。若部署模板统一注入了 `AGENTSIGHT_SESSION_BOOTSTRAP_FD`，直连启用前须移除该变量，留空也会被视为已设置。

```bash
export AGENTSIGHT_SESSION_ENABLED=1
export AGENTSIGHT_CGROUP_CONFIG=/etc/agentsight/cgroup.json
export AGENTSIGHT_SESSION_CONFIG=/etc/agentsight/session.json
unset AGENTSIGHT_SESSION_BOOTSTRAP_FD
```

容器侧使用 [cgroup 文件防护接口](cgroup-file-protection-interface_zh.md) 的 `AGENTSIGHT_CGROUP_CONFIG`，提供 `observed_kubernetes`、可信 Pod 和业务文件视图。当前联调使用 cgroup v1 memory。holder 无需挂载业务 cgroupfs，仍需能解析业务文件对象。

将 `AGENTSIGHT_SESSION_CONFIG` 指向 holder 所有的私有普通文件，建议权限 `0600`，单硬链接，最大 128 KiB。直连配置如下，示例值要替换为实际值。

```text
{
  "runtime_uid": 1000,
  "carrier_socket": "/run/agent-sec-core/carrier.sock",
  "instances": [{
    "instance_key": "00000000-0000-4000-8000-000000000020",
    "cgroup_id": "912345",
    "hierarchy": "v1_memory",
    "kernel_boot_id": "00000000-0000-4000-8000-000000000030",
    "kernel_pid": 12345,
    "start_boottime_ns": 1234567890123,
    "pid_namespace_inode": 4026532501,
    "pid_namespace_level": 1,
    "managed_directories": ["/workspaces/a", "/workspaces/b"]
  }]
}
```

- `runtime_uid` 是 holder 需要核验的连接方 UID。AW 配置的 `peer_uid` 或 `peerUid` 则指向监听方。两端均从可信配置取值。
- [实例证明字段](https://github.com/Daydreamer-Li/anolisa/blob/976a017f918aa6a570d17863f8d2b7a49341f87c/src/agentsight/crates/agentsight-enforcer/src/session_guard/proof.rs)由部署侧提供。`kernel_pid` 使用初始 PID namespace 的 TGID，`start_boottime_ns` 使用内核原始启动纳秒。不能将 `/proc/<pid>/stat` 的 tick 换算后填入。目录使用业务视图内的绝对路径，不能是根目录、重复或相互包含。
- 只向业务侧共享载体 socket 所在目录，可只读挂载并允许遍历。目录归 holder 所有，组和其他用户不可写。holder 拒绝覆盖同名节点。控制 socket 和实例证明留在私有目录。
- 直连模式不设置 `AGENTSIGHT_SESSION_BOOTSTRAP_FD` 或 `bootstrap_uid`。这两个参数属于旧的预连接测试模式。两种模式互斥。
- 直连启动会实际验证 `file_open` 和 `socket_getsockopt` 的 BPF LSM 回调。任一回调缺失就停止启动。Agent 不需要调用 `bpf()` 或获得 eBPF 权限。

### 联调结果

- **开关兼容性。** 在 Linux x86_64 上，未设置或关闭开关时，注入无效的会话路径和预连接 FD 后，PID 防护和纯 cgroup 防护均通过回归。显式开启且缺少构建能力或必要配置时，进程按预期退出。
- **文件描述符限制。** 在测试机上将 `RLIMIT_NOFILE` 设为 24 时，真实 ActPlane 后端在创建 BPF Map 时报告 `Too many open files`。开关改动前后均可复现。此时先核对服务进程的文件描述符上限，不能据此推算最低可用值。下文的 ACS 锁定内存限额属于另一项资源限制。

- 在 Linux `5.10.134-19.2.an8.x86_64`、cgroup v1 上，本文引用版本的内核组件通过 38 项检查，预连接夹具通过 65 项，主干 AW SDK的 Python 直连通过 77 项，Node.js SDK 直连通过 31 项。holder 不挂载 cgroupfs，非特权 AW 进程接收真实 Map。验证包括错误进程、错误确认、重复领取、A/B 切换、容器基线和共享映射写权限检查。
- [联调程序](https://github.com/Daydreamer-Li/anolisa/blob/976a017f918aa6a570d17863f8d2b7a49341f87c/src/agentsight/crates/agentsight-enforcer/tests/session_holder_live.py) 提供进程证明并模拟 SecCore。**生产侧仍需落实可信进程证明的来源，以及 AW 和 SecCore 如何在任务派发前同步就绪结果。** 业务会话 ID 无法单独解决这两项。
- **ACS 传输验证**　在 `5.10.134-18.0.15.lifsea8.x86_64` 的隔离 Pod 中保持 `shareProcessNamespace=false`，使用独立 C 探针。持有端有 BPF 和 PERFMON 能力、锁定内存限额为 64 KiB 时，`memfd` 交付成功，创建 BPF Map 返回 `EPERM`。测试时为持有端加 SYS_RESOURCE 并将进程限额调至 64 MiB 后，非特权接收方通过只读挂载连接，收到真实的 1024 × 64 字节可映射 ARRAY，完成共享写入、持有端读回和确认。未测定最低限额。
- **ACS 钩子验证**　同一探针在 ACS 成功加载并挂接两个 LSM 程序，实际打开文件和查询 `SO_PEERCRED` 后，`file_open` 与 `socket_getsockopt` 回调计数均为 0。对照 Linux 主机两者均为 1。该 ACS 环境尚不能验证连接身份和文件判权，需平台启用并验证这两个钩子。

### 适用范围

- `file_syscalls` 不提供同一进程内的内存隔离。共享映射新申请写权限时会重新判定，既有映射已获权限、已经读出的数据和异步 I/O 不承诺可撤回。常驻服务代执行不能依靠 Shell 继承传递身份。
- 控制 worker 更换与整个 holder 重启不同。holder 丢失状态后先停派，重新建立容器登记和基线、Runtime 绑定、FD 交付与各会话策略，逐项核对就绪后再恢复。

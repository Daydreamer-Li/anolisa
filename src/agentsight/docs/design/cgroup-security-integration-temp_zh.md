# 安全联调：cgroup 文件防护（临时）

[English](cgroup-security-integration-temp.md)

> 普通拦截交付，个人fork分支`feature/sight/cgroup-file-guard`，代码/测试基线`8f4a07e5e`。请使用该提交或更新版本重新构建；不要复用初始删除版二进制。不是正式发布，不承诺完整读写准入；提PR前只移除本临时文档及英文配套，保留实现代码。

本版已精简普通路径的冗余处理：提交逻辑与审计状态按职责收敛，复用已核验的对象身份，不重复读取元数据；移除不纳入交付的完整准入实验扩展。安全校验、失败保旧和回归测试保持。

## 1. 本次可联调范围

- 支持 `v1_memory` / `v2_unified`，同一执行实例不混用，绑定容器根及全部后代。
- 默认支持文件、同挂载目录树的**仅删除**防护。显式`coverage_mode=file_syscalls`支持普通文件读写及截断，包括安装前已打开的FD；不冻结业务。
- 目录支持新文件、新子目录、精确名称排除和已有目录子树排除。精确文件不接受排除项。
- 每容器一份活动 Binding；更新、失败保旧、迟到旧解绑、显式撤销和 enforcer 工作进程重启已验证。
- **当前不开放**full完整读写准入、已有映射保证、全部异步入口、跨挂载/符号链接拓扑、整个 sidecar 重启恢复；这不是“永久无法实现”的结论。测试过的io_uring UNLINKAT不代表任意异步操作全覆盖。本版已实现有界拒绝审计，不代表所有允许访问或永久存档。

### 能力边界与未完成项归属

结论：Sight已经实现普通读写防护，但完整读写安全准入没有完成。缺口同时包含Sight待研发逻辑和目标内核候选路径的实际限制，不能全部归因为ACS，也不能说代码已经齐全、只差打开开关。

| 项目 | 当前交付状态 | 判断与后续责任 |
| --- | --- | --- |
| 普通文件读写、已有FD、截断、同挂载目录删除 | 已实现，按声明范围本机验证 | 使用file_syscalls或仅删除模式；ACS部署另行验收 |
| 容器重建后重新登记、worker重启保留防护 | 已实现，有限范围验证 | 可信接入方更新真实配置；Sight不重启，历史根占用八槽上限，不承诺无限重建 |
| 完整映射清单和检查到提交的竞态控制 | Sight尚未实现完整安全方案 | 必须核验既有映射，并控制检查期间新mmap/mprotect、fork和迁入任务的竞态，不能用无锁扫描代替；存在危险映射时可以拒绝准入，不是强行撤销映射 |
| 全部异步入口及此前已授权I/O | Sight尚未实现/完整覆盖未验证 | 需逐入口解决请求归属、在途操作对账及生效边界，不能用一个UNLINKAT测试概括 |
| 任意文件拓扑及对象替换 | 本版不保证 | 跨挂载/符号链接/特殊文件和目录既有硬链接明确拒绝；精确对象被外部替换后须重新apply。目录祖先最多64层，超深或身份未知会保守拒绝，可能影响目标的超深目录访问 |
| 锁保护内存映射读取候选机制 | 本机5.10候选路径受阻，其他路线未排除 | raw/普通LSM/sleepable LSM均拒绝bpf_find_vma，task_vma缺BTF；Sight先确定安全路线，平台核实所需机制，Sight仍须实现完整清单和检查到生效的竞态控制。不能断言必须升级或升级即可解决 |
| 有界拒绝审计 | 已实现并验证 | 内核真实对象关联绑定版本，分页/丢失检测及worker重启保留；不是持久无丢失完整审计 |
| 整个Sight持有者/sidecar退出连续性、安全回收 | 本阶段未交付，不是已证明做不到 | 需可靠对象保活、状态恢复/接管和旧代际回收机制；现有pin不足以保证，不把FD长期托管转给SecCore |

完整准入探索只保留已验证限制，不随普通交付打包实验入口。本机sleepable钩子对照可用、锁保护VMA候选不可用；不能推广到全部5.10/ACS，也不能说所有方案都不可行。

不能承诺的本质边界：文件规则不能收回已经读入内存的数据或撤销已完成的修改；现有文件LSM钩子不能逐次检查CPU对已有映射的直接访问。安全准入须先排除危险映射或拒绝安装，不能把“安装成功”当作已消除它们。只保护登记根及后代；迁出根、外部服务代执行和同进程Session隔离不因cgroup绑定自动覆盖。控制资源可被业务直接篡改的部署也不能承诺可靠防护。

不影响正常业务的约束不降低：不冻结全业务、不擅自改UID/权限/启动，不误拦非目标或未禁止操作；策略禁止的访问返回拒绝是预期效果。不是零性能开销承诺，当前小规模观察不足以证明生产性能。

本次交付仅接受已声明范围的READY。业务若要求完整映射/异步覆盖，当前full读写必须返回unsupported_environment，不应用普通模式替代验收。

详细字段与错误码以[接口契约](acs-cgroup-seccore-interface_zh.md)为准。

## 2. 启动前准备

业务与 Sight 必须位于同一运行内核，BPF-LSM 已激活、BTF 可读。Sight 需要实际 BPF/PERFMON 能力和足够 memlock；本方案不要求共享 PID、privileged、SYS_ADMIN、SYS_PTRACE 或 SecCore 长期持有 FD。

可信接入方须提供容器根 cgroup 的实际可访问目录及正确业务文件视图。只提供 cgroup ID 或在 sidecar 创建同名文件不够。对象来源是可信部署配置，不是动态容器发现服务；拿不到业务视图时不能开始拦截联调。

从仓库 `src/agentsight/` 构建原生 Linux 联调产物，需要 Rust、clang、bpftool 和 libbpf 构建依赖：

```bash
cargo build -p agentsight-enforcer --bins --example cgroup_file_guard --features cgroup-file-guard --locked
```

不启动 `agentsight serve`，不使用 HTTP 7396 调用此 cgroup 接口。此构建的旧 PID 后端默认是 Mock，不能拿旧 PID health 当作真实防护验收。

准备私有控制目录（本进程拥有且其他用户不可写）和 `0600` 的部署配置，例如 `/run/agentsight/cgroup-deployment.json`。以下全部实例值和路径是占位值，必须替换为可信发现的真实对象：

```json
{
  "version": 1,
  "trusted_uid": 0,
  "targets": [{
    "target": {
      "registration_id": "00000000-0000-4000-8000-000000000010",
      "kernel_boot_id": "00000000-0000-4000-8000-000000000020",
      "pod_uid": "00000000-0000-4000-8000-000000000030",
      "container_id": "containerd://example-instance",
      "hierarchy": "v1_memory",
      "cgroup_id": "12345678901234567",
      "root_level": 2,
      "include_descendants": true,
      "file_view_generation": 1
    },
    "directory": "/example/agent-memory-cgroup",
    "view": "/example/agent-file-view"
  }]
}
```

`trusted_uid` 是控制客户端实际 UID；部署配置中的内部 target 不等于普通注册请求。配置最大 32 KiB，目标最多 8 个。`view` 是业务路径解析根：策略 `/secret.txt` 解析为该根下的对象。`root_level` 是完整内核层级，不是局部挂载深度。

容器新建/重建后，可信部署方以同路径原子替换私有配置，再发精简登记请求。未知根登记会重新读取并完整核验配置，无需重启持有者或工作进程；同一已知根重试仍核验保留对象，不依赖新配置。刷新只增加新根，不能改变 `trusted_uid`、`pin_directory` 或已有实例/视图。配置删除旧条目不会解绑，仍需显式 detach/release。旧根槽不复用，八根上限包含持有者生命期内保留的旧根，超限拒绝，不可声称无限容器重建支持。

部署侧先预设足够 memlock，再以前述目录与真实配置启动。本机受限 BPF/PERFMON 对照在 64 MiB 上限下加载失败、继承不限上限后通过；这是实验条件，不推荐把不限值或 64 MiB 直接当生产默认，也不代表预分配内存。

```bash
AGENTSIGHT_CGROUP_CONFIG=/run/agentsight/cgroup-deployment.json \
AGENTSIGHT_ENFORCER_SOCKET=/run/agentsight/enforcer.sock \
./target/debug/agentsight-enforcer
```

该进程是 Sight 持有者，会启动提供 UDS 的 enforcer 子进程。仅子进程重启可保留状态，停止持有者超出本次连续性保证。Socket 为 `0660`，客户端还须具备文件访问权限并匹配 `trusted_uid`；联调可先用同 UID，生产隔离仍须保证业务容器拿不到控制通道。

## 3. 控制协议与调用顺序

使用 `AF_UNIX/SOCK_STREAM`，每连接一个请求/响应；紧凑 JSON 加 `\n`，最大 1 MiB，客户端总超时建议 5 秒。完整请求模板：

```json
{
  "protocol_version": 5,
  "request_id": "00000000-0000-4000-8000-000000000001",
  "command": {
    "command": "cgroup",
    "params": {"version": 2, "operation": {"command": "get_capabilities"}}
  }
}
```

后续替换 `operation`，每次调用使用新的 `request_id`：

| 顺序 / operation.command | operation.params | 结果 |
| --- | --- | --- |
| `get_capabilities` | 不传 | 核验对应删除能力、目标/文件/内核/后代及进程恢复能力 |
| `register_cgroup_target` | kernel_boot_id、hierarchy、cgroup_id；root_level 可选 | 保存 Sight 返回的 registration_id，登记不等于保护生效 |
| `apply_cgroup_file_policy` | 下方策略对象 | 首次 expected_generation=0，保存成功 generation |
| `get_binding` / `list_bindings` | get 传 binding_id；list 不传 | 查询真实状态，响应丢失后先对账 |
| `get_cgroup_audit` | after_sequence（首次0）、limit（1–64） | 有界拒绝事件分页，使用next_sequence续读 |
| `detach_cgroup_file_policy` | registration_id、binding_id、expected_generation | 明确撤销该 Binding |
| `release_cgroup_target` | registration_id | 解绑后释放；活动 Binding 存在时拒绝 |

普通读写策略的 `operation.params` 示例（登记 ID 替换为真实返回值）：

```json
{
  "registration_id": "00000000-0000-4000-8000-000000000010",
  "binding_id": "00000000-0000-4000-8000-000000000040",
  "policy_id": "security-file-policy",
  "policy_revision": "revision-1",
  "expected_generation": 0,
  "coverage_mode": "file_syscalls",
  "policy_mode": "enforce",
  "file_protection_policy": {
    "version": 1,
    "topology_mode": "static_at_apply",
    "targets": [{
      "path": "/secret.txt",
      "kind": "exact_file",
      "protections": {"read": true, "ordinary_write": true, "delete": false},
      "exclusions": []
    }]
  }
}
```

能力查询须确认file_syscall_read_protection/file_syscall_write_protection为true；不能用仍为false的file_read_protection/ordinary_write_protection判断已具备完整保护。file_syscalls覆盖open、read/pread/readv、write/pwrite/writev、追加、O_TRUNC、truncate/ftruncate；目录枚举和无关属性不按内容读写拒绝。已有映射、全部异步入口、此前已授权的在途操作仍在保证之外，状态会列出gaps。

如果只测删除，省略coverage_mode（默认full）并使用read=false、ordinary_write=false、delete=true。full包含读写仍明确拒绝，不静默降级。

目录将 `kind` 改为 `directory_tree`、路径指向业务目录。排除项使用 `{ "path": "/protected/allowed", "kind": "exact_entry" }` 或 `directory_subtree`，必须严格位于目标之下。名称排除要求真实父目录已存在；子树排除要求真实目录已存在、同挂载。未知条件整份拒绝，不静默缩小策略。

更新保持 `policy_id`，使用新的 `binding_id` / `policy_revision`，携带已确认 generation；不先解绑。相同成功请求重试复用原 ID 和原 expected_generation。旧解绑使用旧 Binding 的 generation，不影响新版本。

## 4. 成功、失败与重试

成功数据位于 `result.Ok.data.data`，检查外层 `result.Ok.response=cgroup` 和内层 `result.Ok.data.response`；错误位于 `result.Err.code/message`。

| 返回 | 安全侧处理 |
| --- | --- |
| 匹配实例/Binding/revision/generation及coverage_mode，state=enforced、policy_committed=true、coverage_ready=true | 声明范围可标 READY；file_syscalls必须回同值，不当作完整映射防护 |
| state=detached、policy_committed=false，Binding 匹配 | 解绑结束 |
| registered 或仅 Ok | 不标 READY |
| degraded / committed_partial | 不标 READY，检查 gaps；不自动解绑 |
| invalid_request / unsupported_policy / unsupported_environment / unauthorized | 修正请求、能力或部署条件，不原样循环重试 |
| generation_conflict / binding_conflict | 先查询，再决定更新 |
| 超时、EOF、commit_indeterminate | 结果未知，先 get/list，再决定同请求重试；不生成新 Binding 或先解绑 |

审计若是安全侧硬要求，核验audit_ready及查询页的history_lost/kernel_dropped/malformed_events。audit_ready=true只表示拒绝通道当前正常，不代表永久无丢失存档。不要因全局 gaps 有读写缺口而误拒绝已支持的仅删除场景，也不要忽略请求中真正需要的能力。

### 拒绝审计查询

operation为`{"command":"get_cgroup_audit","params":{"after_sequence":0,"limit":64}}`，成功内部response=audit，数据含events、next_sequence、oldest_sequence、history_lost、kernel_dropped、malformed_events。事件包含登记/Binding/策略版本、generation、monotonic时间、实际inode/dev/分配代际、内核PID/TID、操作位及EPERM；新对象无inode时parent_identity=true表示父目录。没有文件内容或不可信路径，不用PID鉴权。

内核ring16KiB、持有者最近128项、每页最多64项。游标过旧明确history_lost；内核丢失或格式/版本关联异常使audit_ready=false，文件规则和generation不受影响。worker重启保留缓存，整个持有者退出不保证历史。调用方需要持久审计时主动分页保存、检查缺口；无丢失完整历史不是本版保证。

## 5. 联调验收清单

- 对容器内进程和新 fork 删除目标：返回 EPERM；未登记容器、未保护文件正常。
- 仅删除策略不禁止普通读写；普通模式只禁读允许写、只禁写允许读，已有FD和截断分别验证。目录新文件及后代继承，排除项正确，目录枚举和元数据正常，重叠规则禁止优先。
- 更新安装失败旧防护仍在；新版本成功后迟到旧解绑不会放开新策略。
- 丢失 apply 回执后查询与同请求重试不重复增加代际。
- 强杀 **enforcer 子进程** 后等待持有者重启它，登记/策略/generation 不变且实际删除仍拒绝；不要把整个 sidecar 重启计入本次通过。
- 显式解绑后删除可执行；活动 Binding 存在时不能 release；容器销毁/重建不复用旧登记。

本机 5.10 的可重复源代码验证：

```bash
python3 crates/agentsight-enforcer/tests/cgroup_delete_native_live.py target/debug/agentsight-enforcer
python3 crates/agentsight-enforcer/tests/cgroup_directory_native_live.py target/debug/agentsight-enforcer
python3 crates/agentsight-enforcer/tests/cgroup_syscall_native_live.py target/debug/agentsight-enforcer
```

需在可创建隔离 cgroup/namespace、已启用 BPF-LSM 的测试机运行，删除夹具还需 `cc`。夹具只操作随机 cgroup 和合成文件，退出自身进程、卸载非 pinned hooks，保留结果及空目录。三个脚本加 `--v2` 可测统一树；不要求 ACS 切换层级。

已验证：普通读写/拒绝审计闭环v1/v2各112项（含旧cgroup销毁、同路径重建、旧身份拒绝和新身份重新保护）、精确删除/配置刷新/拒绝审计各92项、目录删除各38项。普通读写夹具保留已有映射仍可访问的缺口证据；不计入完整保证。接管扩展30项验证新增截断钩子缺失时拒绝并保留旧规则，不自动清场。八个内核maps包括审计ring/丢失计数，旧pins缺新map时拒绝且不清场。ACS真容器、SecCore客户端、全部异步入口及完整读写仍需分别验收。不要直接用于未核验的生产防护。

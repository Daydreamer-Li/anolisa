# 安全联调：cgroup 文件防护（临时）

[English](cgroup-security-integration-temp.md)

> 适用`feature/sight/cgroup-file-guard`分支，代码基线`e867836c1`或更新版本，重新构建新的嵌套能力结构。cgroup请求不带子协议version，外层protocol_version=5不变，非正式发布；提PR前移除本临时文档及英文配套。

## 1. 已实现功能

- 支持`v1_memory`和`v2_unified`，同一实例不混用；覆盖登记根及已有、新建后代。
- 普通读写：显式选择`coverage_mode=file_syscalls`，拦截普通文件读写、追加和截断，包括策略安装前已打开的FD；不冻结业务。
- 删除防护：精确文件和同挂载目录树。目录覆盖新文件/子目录，支持精确名称及已有子树排除；精确文件不接受排除项。
- 单活动Binding：新版本原子替换、失败保旧、旧解绑不影响新版本、查询、显式解绑与释放。
- 容器重建：更新可信配置后登记新身份，无需重启Sight；enforcer工作进程重启保留原登记和防护。
- 拒绝审计：内核真实事件关联Binding版本，支持分页、丢失检测，工作进程重启保留记录。

### 能力边界

| 未实现或限制 | 当前行为 |
| --- | --- |
| 完整读写安全准入 | cgroup.coverage_modes不含full，full包含读写时拒绝；已有映射仍可能直接访问 |
| 其他文件入口及在途操作 | 全部异步、未列出的ioctl/特殊文件系统操作不保证覆盖；已授权操作、已读数据和已完成修改不能追回 |
| 整个持有者/sidecar退出连续性 | 不保证持续防护或恢复；只保证持有者存活时的worker重启 |
| 任意文件拓扑 | 跨挂载、符号链接、特殊文件及目录既有硬链接拒绝；精确对象被替换或身份变化后须重新apply，不自动跟踪 |
| 文件目录深度 | 祖先匹配最多64层，超深/身份未知保守拒绝，可能影响目标的超深目录访问 |
| 无限更新/自动安全回收 | 最多8个根（含历史根）、256条Binding记录；规则/边界与持有引用各4096，历史代际计入；策略元数据512KiB，满容量拒绝 |
| 保护范围外的访问 | 迁出根、外部服务代执行、同进程多Session不自动覆盖；业务不能取得或篡改控制资源 |
| 完整审计与性能保证 | 不记录全部允许访问或自动永久存档，不保证无丢失历史；不承诺零开销或未经验证的生产性能 |

完整字段和错误码见[接口契约](acs-cgroup-seccore-interface_zh.md)。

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

容器重建后，可信接入方原子更新同路径私有配置，再登记新cgroup身份。Sight核验新对象并生成新registration_id，无需重启。旧实例仍需显式detach/release，配置移除不自动解绑；刷新不能改变trusted_uid、pin_directory或已有实例/视图。

部署侧预设并验证足够的memlock后启动，不使用固定上限作为容量保证：

```bash
AGENTSIGHT_CGROUP_CONFIG=/run/agentsight/cgroup-deployment.json \
AGENTSIGHT_ENFORCER_SOCKET=/run/agentsight/enforcer.sock \
./target/debug/agentsight-enforcer
```

该进程是 Sight 持有者，会启动提供 UDS 的 enforcer 子进程。仅子进程重启可保留状态，停止持有者超出本次连续性保证。Socket为0660，客户端须具备访问权限并匹配trusted_uid；不额外识别SecCore进程或按租户划分Binding权限。业务容器不能取得控制通道。

## 3. 控制协议与调用顺序

使用 `AF_UNIX/SOCK_STREAM`，每连接一个请求/响应；紧凑 JSON 加 `\n`，最大 1 MiB，客户端总超时建议 5 秒。完整请求模板：

```json
{
  "protocol_version": 5,
  "request_id": "00000000-0000-4000-8000-000000000001",
  "command": {
    "command": "cgroup",
    "params": {"operation": {"command": "get_capabilities"}}
  }
}
```

后续替换 `operation`，每次调用使用新的 `request_id`：

| 顺序 / operation.command | operation.params | 结果 |
| --- | --- | --- |
| `get_capabilities` | 不传 | 读取cgroup操作和coverage_modes，并核验对象、目录、后代、恢复及审计能力 |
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

能力查询读取result.Ok.data.data.cgroup：按需确认read/write为true，coverage_modes包含file_syscalls。四个旧平铺读写字段已移除，PID仍使用原health。file_syscalls覆盖open、read/pread/readv、write/pwrite/writev、追加、O_TRUNC、truncate/ftruncate；目录枚举和无关属性不按内容读写拒绝。已有映射、全部异步入口、此前已授权的在途操作仍在保证之外，状态会列出gaps。

如果只测删除，核对cgroup.delete和精确文件/目录删除细分能力，可省略coverage_mode（默认full），使用read=false、ordinary_write=false、delete=true；coverage_modes只限定读写，不限制仅删除。full包含读写仍整份拒绝，不静默降级。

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

审计有要求时，同时检查audit_ready和查询页的丢失字段；audit_ready=true只表示当前拒绝通道正常。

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

以上功能已在本机Linux 5.10的v1/v2验证；ACS实际部署需独立验收。旧pins缺少当前map/钩子或ABI不符时拒绝接管，不自动清场。

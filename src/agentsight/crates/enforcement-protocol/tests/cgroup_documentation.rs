//! 文档示例与实际类型的校验，随文档提交以支持独立回退。
use agentsight_enforcement_protocol::*;

#[test]
fn documented_examples_decode_as_real_wire_types() {
    let document = include_str!("../../../docs/design/acs-cgroup-seccore-interface_zh.md");
    let mut count = 0;
    let mut successful_types = std::collections::BTreeSet::new();
    for block in document.split("```json\n").skip(1) {
        let json = block.split("\n```").next().unwrap();
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        if value.get("protocol_version").is_some() {
            if value.get("result").is_some() {
                let response: Response = serde_json::from_value(value).unwrap();
                assert_eq!(response.protocol_version, PROTOCOL_VERSION);
                if let Ok(body) = response.result {
                    let ResponseBody::Cgroup(body) = body else {
                        panic!("not a cgroup response");
                    };
                    let kind = match body {
                        CgroupResponse::Capabilities(capabilities) => {
                            assert_eq!(
                                capabilities.cgroup,
                                CgroupFileCapabilities {
                                    read: true,
                                    write: true,
                                    delete: true,
                                    coverage_modes: vec![CgroupCoverageMode::FileSyscalls],
                                }
                            );
                            "capabilities"
                        }
                        CgroupResponse::Registered(target) => {
                            target.validate().unwrap();
                            "registered"
                        }
                        CgroupResponse::Binding(status) => {
                            assert_documented_status(&status);
                            assert_eq!(status.state, CgroupBindingState::Enforced);
                            "binding"
                        }
                        CgroupResponse::Bindings(statuses) => {
                            for status in statuses {
                                assert_documented_status(&status);
                            }
                            "bindings"
                        }
                        CgroupResponse::Detached(status) => {
                            assert_documented_status(&status);
                            assert_eq!(status.state, CgroupBindingState::Detached);
                            "detached"
                        }
                        CgroupResponse::Audit(_) => "audit",
                        CgroupResponse::Released { registration_id } => {
                            assert!(!registration_id.is_nil());
                            "released"
                        }
                    };
                    successful_types.insert(kind);
                }
            } else {
                let request: Request = serde_json::from_value(value).unwrap();
                let Command::Cgroup(payload) = request.command else {
                    panic!("not a cgroup request");
                };
                payload.validate().unwrap();
            }
        } else {
            let operation: CgroupOperation = serde_json::from_value(value).unwrap();
            CgroupRequest::new(operation).validate().unwrap();
        }
        count += 1;
    }
    assert_eq!(count, 11);
    assert_eq!(
        successful_types,
        std::collections::BTreeSet::from([
            "capabilities",
            "registered",
            "binding",
            "bindings",
            "detached",
            "released",
        ])
    );
}

fn assert_documented_status(status: &CgroupBindingStatus) {
    status.target.validate().unwrap();
    assert!(!status.binding_id.is_nil());
    assert!(status.generation > 0);
    match status.state {
        CgroupBindingState::Enforced => assert!(status.policy_committed && status.coverage_ready),
        CgroupBindingState::Detached => assert!(!status.policy_committed && !status.coverage_ready),
        _ => {}
    }
    if !status.audit_ready {
        assert!(status.gaps.iter().any(|gap| gap == "audit_unavailable"));
    }
}

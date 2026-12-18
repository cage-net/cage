use runtime_api::{Action, Request, Response, check_response, usage};
use serde_json::json;

#[test]
fn decodes_existing_application_usage_requests() {
    let wire = json!({
        "protocolVersion": 1,
        "requestId": "usage",
        "action": {
            "action": "applicationUsage",
            "request": {"operation": "read", "query": {"application": "com.example"}}
        }
    });
    let request: Request = serde_json::from_value(wire).unwrap();
    let Action::ApplicationUsage {
        request: usage::Request::Read { query },
    } = &request.action
    else {
        panic!("expected an application usage query");
    };
    assert_eq!(query.application.as_deref(), Some("com.example"));
    assert!(!query.breakdown);
    let encoded = serde_json::to_value(request).unwrap();
    assert_eq!(encoded["action"]["action"], "applicationUsage");
    assert!(
        encoded["action"]["request"]["query"]
            .get("identityPrefix")
            .is_none()
    );
}

#[test]
fn legacy_status_response_round_trips_without_optional_fields() {
    let wire = json!({
        "requestId": "status",
        "status": {
            "protocolVersion": 1,
            "backendVersion": "0.3.0",
            "backend": "listeners",
            "instanceId": "backend",
            "revision": 3,
            "phase": "running",
            "enabled": true,
            "canToggle": true,
            "message": "",
            "capabilities": []
        },
        "snapshot": null,
        "error": null
    });
    let response: Response = serde_json::from_value(wire.clone()).unwrap();
    let response = check_response("status", response).unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), wire);
}

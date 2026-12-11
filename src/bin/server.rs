//! HTTP server and dashboard for the Agent Access Control gateway (v0.4).
//!
//! Exposes the gateway over HTTP so a browser dashboard can submit tool
//! requests and watch the authorization decisions and audit trail live.
//! This is a prototype transport, not a production MCP gateway.
//!
//! Routes:
//! - `GET  /`          -> the dashboard page
//! - `POST /authorize` -> run one request through the gateway, return the decision
//! - `GET  /audit`     -> the audit trail as a JSON array

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::State,
    response::Html,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use agent_access_control_lab::audit::AuditLogger;
use agent_access_control_lab::authz::{
    Decision, DenialReason, Effect, Operation, RequestId, Tool, ToolRequest,
};
use agent_access_control_lab::gateway::{
    ApprovalResponse, GatewayError, GatewayOutcome, handle_request,
};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::policy::{LoadedPolicy, PolicyLoader};
use agent_access_control_lab::tools::{FileToolExecutor, ToolRegistry};

// Resolved from the package directory at build time so the server works
// regardless of the current working directory it is launched from.
const POLICY_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/policy.json");
const AUDIT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/audit/demo.jsonl");
const DATA_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/database.json");
const ADDR: &str = "127.0.0.1:3002";

/// Shared, read-only application state. All components are immutable at the
/// request boundary (the logger only appends), so no lock is needed.
struct AppState {
    policy: LoadedPolicy,
    registry: ToolRegistry,
    executor: FileToolExecutor,
    logger: AuditLogger,
    audit_path: String,
}

#[tokio::main]
async fn main() {
    // Fail closed: without a valid policy there is no authorization, so the
    // gateway must refuse to start rather than serve requests undefended.
    let policy = match PolicyLoader::load_file(POLICY_PATH) {
        Ok(policy) => policy,
        Err(error) => fatal(&format!("cannot load policy {POLICY_PATH}: {error:?}")),
    };

    let mut registry = ToolRegistry::new();
    if let Err(error) = registry.register(
        Tool::new("database").unwrap(),
        [
            Operation::new("read").unwrap(),
            Operation::new("delete").unwrap(),
        ],
    ) {
        fatal(&format!("tool registration failed: {error:?}"));
    }

    let state = Arc::new(AppState {
        policy,
        registry,
        executor: FileToolExecutor::new(DATA_PATH),
        logger: AuditLogger::new(AUDIT_PATH),
        audit_path: AUDIT_PATH.to_owned(),
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/classic", get(classic))
        .route("/authorize", post(authorize))
        .route("/audit", get(audit))
        .route("/policy", get(policy_view))
        .route("/mcp", post(mcp))
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind(ADDR).await {
        Ok(listener) => listener,
        Err(error) => fatal(&format!("cannot bind {ADDR}: {error}")),
    };

    println!("Agent Access Control dashboard: http://{ADDR}");
    println!("MCP/JSON-RPC endpoint: POST http://{ADDR}/mcp");

    if let Err(error) = axum::serve(listener, app).await {
        fatal(&format!("server error: {error}"));
    }
}

/// Prints a fatal error and exits fail-closed (the server never starts).
fn fatal(message: &str) -> ! {
    eprintln!("FATAL: {message}");
    eprintln!("Refusing to start (fail-closed): no authorization means no access.");
    std::process::exit(1);
}

async fn index() -> Html<&'static str> {
    Html(include_str!("dashboard3d.html"))
}

/// The original flat dashboard, kept as an offline-friendly fallback
/// (it needs no CDN, unlike the 3D view).
async fn classic() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}

/// Returns the loaded policy (metadata + rules) so the dashboard can show
/// exactly which rules are in force.
async fn policy_view(State(state): State<Arc<AppState>>) -> Json<Value> {
    let loaded = &state.policy;
    let rules: Vec<Value> = loaded
        .policy()
        .rules()
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id().as_str(),
                "role": rule.role().as_str(),
                "tool": rule.tool().as_str(),
                "operation": rule.operation().as_str(),
                "effect": effect_str(rule.effect()),
            })
        })
        .collect();

    Json(json!({
        "metadata": {
            "policy_id": loaded.metadata().policy_id(),
            "name": loaded.metadata().name(),
            "revision": loaded.metadata().revision(),
        },
        "rules": rules,
    }))
}

async fn audit(State(state): State<Arc<AppState>>) -> Json<Vec<Value>> {
    let records = std::fs::read_to_string(&state.audit_path)
        .map(|contents| {
            contents
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .collect()
        })
        .unwrap_or_default();

    Json(records)
}

async fn authorize(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AuthorizeRequest>,
) -> Json<AuthorizeResponse> {
    let request = match build_request(&payload) {
        Ok(request) => request,
        Err(message) => return Json(AuthorizeResponse::error(message)),
    };

    let approve = |_: &ToolRequest, _: &Decision| {
        if payload.approve {
            ApprovalResponse::Approved
        } else {
            ApprovalResponse::Rejected
        }
    };

    let outcome = handle_request(
        &request,
        &state.registry,
        state.policy.policy(),
        &state.executor,
        &state.logger,
        approve,
    );

    Json(AuthorizeResponse::from_outcome(outcome))
}

/// Body of a `POST /authorize` request.
#[derive(Deserialize)]
struct AuthorizeRequest {
    agent_id: String,
    #[serde(default)]
    roles: Vec<String>,
    tool: String,
    operation: String,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    approve: bool,
}

/// Response describing the gateway decision for the dashboard.
#[derive(Serialize)]
struct AuthorizeResponse {
    effect: String,
    reason: String,
    matched_rule_id: Option<String>,
    denial_reason: Option<String>,
    executed: bool,
    output: Option<Value>,
    error: Option<String>,
}

impl AuthorizeResponse {
    fn error(message: String) -> Self {
        Self {
            effect: "error".to_owned(),
            reason: message.clone(),
            matched_rule_id: None,
            denial_reason: None,
            executed: false,
            output: None,
            error: Some(message),
        }
    }

    fn from_outcome(outcome: Result<GatewayOutcome, GatewayError>) -> Self {
        match outcome {
            Ok(GatewayOutcome::Executed { decision, result }) => Self {
                effect: effect_str(decision.effect()).to_owned(),
                reason: decision.reason().to_owned(),
                matched_rule_id: decision.matched_rule_id().map(|id| id.as_str().to_owned()),
                denial_reason: None,
                executed: true,
                output: Some(result.output().clone()),
                error: None,
            },
            Ok(GatewayOutcome::Blocked { decision }) => Self {
                effect: effect_str(decision.effect()).to_owned(),
                reason: decision.reason().to_owned(),
                matched_rule_id: decision.matched_rule_id().map(|id| id.as_str().to_owned()),
                denial_reason: decision.denial_reason().map(denial_str),
                executed: false,
                output: None,
                error: None,
            },
            Err(error) => Self::error(format!("{error:?}")),
        }
    }
}

fn build_request(payload: &AuthorizeRequest) -> Result<ToolRequest, String> {
    let agent_id = AgentId::new(payload.agent_id.clone()).map_err(|error| format!("{error:?}"))?;

    let mut roles = Vec::with_capacity(payload.roles.len());
    for role in &payload.roles {
        roles.push(Role::new(role.clone()).map_err(|error| format!("{error:?}"))?);
    }

    let identity = AgentIdentity::new(agent_id, roles).map_err(|error| format!("{error:?}"))?;
    let request_id = RequestId::new(request_id()).map_err(|error| format!("{error:?}"))?;
    let tool = Tool::new(payload.tool.clone()).map_err(|error| format!("{error:?}"))?;
    let operation = Operation::new(payload.operation.clone()).map_err(|error| format!("{error:?}"))?;

    Ok(ToolRequest::new(
        request_id,
        SystemTime::now(),
        identity,
        tool,
        operation,
        payload.arguments.clone(),
    ))
}

fn request_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    format!("req-{nanos}")
}

fn effect_str(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::Deny => "deny",
        Effect::RequireApproval => "require_approval",
    }
}

fn denial_str(reason: DenialReason) -> String {
    match reason {
        DenialReason::UnknownTool => "unknown_tool",
        DenialReason::UnknownOperation => "unknown_operation",
        DenialReason::NoMatchingRule => "no_matching_rule",
        DenialReason::ExplicitDeny => "explicit_deny",
    }
    .to_owned()
}

// ----------------------------------------------------------------------------
// MCP / JSON-RPC 2.0 request handling
//
// This is the request-handling layer: it speaks JSON-RPC 2.0 over HTTP and
// handles the MCP methods `tools/list` and `tools/call`, each mediated by the
// gateway. A full MCP server (initialize handshake, capability negotiation,
// stdio/SSE transport via the rmcp SDK) is future work. Identity is taken from
// the request params here; a production gateway resolves it from the
// authenticated transport instead.
// ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

async fn mcp(State(state): State<Arc<AppState>>, Json(request): Json<JsonRpcRequest>) -> Json<Value> {
    let id = request.id.clone();
    let response = match request.method.as_str() {
        "tools/list" => rpc_result(id, tools_list()),
        "tools/call" => tools_call(&state, id, &request.params),
        other => rpc_error(id, -32601, &format!("Method not found: {other}"), None),
    };
    Json(response)
}

fn tools_list() -> Value {
    let schema = json!({
        "type": "object",
        "properties": { "table": { "type": "string" } },
        "required": ["table"]
    });
    json!({
        "tools": [
            { "name": "database.read", "description": "Read rows from a table", "inputSchema": schema },
            { "name": "database.delete", "description": "Delete a table", "inputSchema": schema }
        ]
    })
}

fn tools_call(state: &AppState, id: Value, params: &Value) -> Value {
    let name = match params.get("name").and_then(|value| value.as_str()) {
        Some(name) => name,
        None => return rpc_error(id, -32602, "Missing params.name", None),
    };

    let (tool, operation) = match split_tool_name(name) {
        Some(parts) => parts,
        None => return rpc_error(id, -32602, "params.name must be '<tool>.<operation>'", None),
    };

    let identity = params.get("identity").cloned().unwrap_or_else(|| json!({}));
    let payload = AuthorizeRequest {
        agent_id: identity
            .get("agent_id")
            .and_then(|value| value.as_str())
            .unwrap_or("mcp-agent")
            .to_owned(),
        roles: identity
            .get("roles")
            .and_then(|value| value.as_array())
            .map(|roles| {
                roles
                    .iter()
                    .filter_map(|role| role.as_str().map(|role| role.to_owned()))
                    .collect()
            })
            .unwrap_or_default(),
        tool: tool.to_owned(),
        operation: operation.to_owned(),
        arguments: params.get("arguments").cloned().unwrap_or_else(|| json!({})),
        approve: params.get("approve").and_then(|value| value.as_bool()).unwrap_or(false),
    };

    let request = match build_request(&payload) {
        Ok(request) => request,
        Err(message) => return rpc_error(id, -32602, &message, None),
    };

    let approve = |_: &ToolRequest, _: &Decision| {
        if payload.approve {
            ApprovalResponse::Approved
        } else {
            ApprovalResponse::Rejected
        }
    };

    let outcome = handle_request(
        &request,
        &state.registry,
        state.policy.policy(),
        &state.executor,
        &state.logger,
        approve,
    );

    match outcome {
        Ok(GatewayOutcome::Executed { result, .. }) => rpc_result(
            id,
            json!({
                "content": [ { "type": "text", "text": result.output().to_string() } ],
                "isError": false,
                "output": result.output()
            }),
        ),
        // A blocked request is surfaced as a JSON-RPC error: the gateway
        // refused it, so the tool was never called.
        Ok(GatewayOutcome::Blocked { decision }) => rpc_error(
            id,
            -32000,
            decision.reason(),
            Some(json!({
                "effect": effect_str(decision.effect()),
                "denial_reason": decision.denial_reason().map(denial_str),
                "matched_rule_id": decision.matched_rule_id().map(|rule| rule.as_str()),
            })),
        ),
        Err(error) => rpc_error(id, -32000, &format!("{error:?}"), None),
    }
}

fn split_tool_name(name: &str) -> Option<(&str, &str)> {
    match name.split_once('.') {
        Some((tool, operation)) if !tool.is_empty() && !operation.is_empty() => {
            Some((tool, operation))
        }
        _ => None,
    }
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i32, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

#[cfg(test)]
mod tests {
    use super::split_tool_name;

    #[test]
    fn splits_valid_tool_name() {
        assert_eq!(split_tool_name("database.read"), Some(("database", "read")));
    }

    #[test]
    fn rejects_names_without_a_dot() {
        assert_eq!(split_tool_name("database"), None);
    }

    #[test]
    fn rejects_empty_parts() {
        assert_eq!(split_tool_name("database."), None);
        assert_eq!(split_tool_name(".read"), None);
    }
}

//! HTTP server and dashboard for the Agent Access Control gateway (v0.4).
//!
//! Exposes the gateway over HTTP so a browser dashboard can submit tool
//! requests and watch the authorization decisions and audit trail live.
//! This is a prototype transport, not a production MCP gateway.
//!
//! Routes:
//! - `GET  /`          -> the 3D dashboard (`/classic` = flat fallback)
//! - `POST /authorize` -> authenticate the token, run the request through the gateway
//! - `GET  /audit`     -> the audit trail as a JSON array
//! - `GET  /policy`    -> the policy in force
//! - `GET  /policy/history` -> every accepted policy revision
//! - `GET  /revocations` -> the revocation list
//! - `GET  /broker`     -> live broker-issued credentials (no secrets)
//! - `POST /broker/issue`  -> issue a short-lived task credential
//! - `POST /broker/rotate` -> swap a broker token for a new one
//! - `POST /mcp`       -> MCP / JSON-RPC 2.0 (tools/list, tools/call)
//!
//! Identity (v0.5): callers present a bearer token. The token is checked
//! against the credential store and the agent id + roles are taken from the
//! store — never from the request body. No valid token, no request.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::State,
    http::header,
    response::{Html, IntoResponse},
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
use agent_access_control_lab::identity::{
    AgentIdentity, AuthError, BrokerError, CredentialBroker, CredentialStore, IssueRequest,
    IssuedCredential, RevocationList,
};
use agent_access_control_lab::policy::PolicyStore;
use agent_access_control_lab::tools::{
    ExecutionError, ExecutionResult, FileToolExecutor, PolicyReloadExecutor, RevocationExecutor,
    ToolExecutor, ToolRegistry,
};

// Resolved from the package directory at build time so the server works
// regardless of the current working directory it is launched from.
const POLICY_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/policy.json");
const AUDIT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/audit/demo.jsonl");
const DATA_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/database.json");
const CREDENTIALS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json");
const REVOCATIONS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/state/revocations.jsonl");
const POLICY_HISTORY_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/state/policy-history.jsonl");
/// Broker limits: an issued credential lives at most 1 h, at most 256 live.
const BROKER_MAX_TTL: Duration = Duration::from_secs(3600);
const BROKER_MAX_LIVE: usize = 256;
const ADDR: &str = "127.0.0.1:3002";

/// Shared application state. Everything is immutable at the request boundary
/// except the revocation list, the broker and the policy store, which guard
/// their own locks, and the logger, which only appends.
struct AppState {
    credentials: CredentialStore,
    broker: CredentialBroker,
    revocations: Arc<RevocationList>,
    policy: Arc<PolicyStore>,
    registry: ToolRegistry,
    executor: AppExecutor,
    logger: AuditLogger,
    audit_path: String,
}

#[tokio::main]
async fn main() {
    // Fail closed: without a valid policy there is no authorization, so the
    // gateway must refuse to start rather than serve requests undefended.
    // The history also forbids starting on an older revision than one
    // already accepted (no silent rollback).
    let policy = match PolicyStore::open(POLICY_PATH, POLICY_HISTORY_PATH) {
        Ok(policy) => Arc::new(policy),
        Err(error) => fatal(&format!("cannot load policy {POLICY_PATH}: {error:?}")),
    };

    // Fail closed: without a credential store no caller can be authenticated.
    let credentials = match CredentialStore::load_file(CREDENTIALS_PATH) {
        Ok(credentials) => credentials,
        Err(error) => fatal(&format!("cannot load credentials {CREDENTIALS_PATH}: {error:?}")),
    };

    // Fail closed: a revocation list that cannot be read could resurrect
    // revoked credentials, so the gateway refuses to start.
    let revocations = match RevocationList::load(REVOCATIONS_PATH) {
        Ok(revocations) => Arc::new(revocations),
        Err(error) => fatal(&format!("cannot load revocations {REVOCATIONS_PATH}: {error:?}")),
    };

    let mut registry = ToolRegistry::new();
    let tools = [
        ("database", vec!["read", "delete"]),
        // Revocation is itself a mediated, audited tool call.
        ("credentials", vec!["revoke"]),
        // So is changing the policy.
        ("policy", vec!["reload"]),
    ];
    for (tool, operations) in tools {
        if let Err(error) = registry.register(
            Tool::new(tool).unwrap(),
            operations.into_iter().map(|operation| Operation::new(operation).unwrap()),
        ) {
            fatal(&format!("tool registration failed: {error:?}"));
        }
    }

    let state = Arc::new(AppState {
        credentials,
        broker: CredentialBroker::new(BROKER_MAX_TTL, BROKER_MAX_LIVE),
        revocations: Arc::clone(&revocations),
        policy: Arc::clone(&policy),
        registry,
        executor: AppExecutor {
            database: FileToolExecutor::new(DATA_PATH),
            credentials: RevocationExecutor::new(revocations),
            policy: PolicyReloadExecutor::new(policy),
        },
        logger: AuditLogger::new(AUDIT_PATH),
        audit_path: AUDIT_PATH.to_owned(),
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/classic", get(classic))
        .route("/authorize", post(authorize))
        .route("/audit", get(audit))
        .route("/policy", get(policy_view))
        .route("/policy/history", get(policy_history))
        .route("/revocations", get(revocations_view))
        .route("/broker", get(broker_view))
        .route("/broker/issue", post(broker_issue))
        .route("/broker/rotate", post(broker_rotate))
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
    let loaded = state.policy.current();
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

/// Every accepted policy revision (revision, file SHA-256, when, by whom).
async fn policy_history(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.policy.history() {
        Ok(history) => Json(json!(history)),
        Err(error) => Json(json!({ "error": format!("{error:?}") })),
    }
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
    // 0. Authentication. The identity comes from the credential store; any
    //    agent id or roles the caller might send are ignored.
    let identity = match authenticate(&state, &payload.token, &payload.tool, &payload.operation) {
        Ok(identity) => identity,
        Err(reason) => return Json(AuthorizeResponse::unauthenticated(reason)),
    };

    let request = match build_request(&identity, &payload.tool, &payload.operation, &payload.arguments) {
        Ok(request) => request,
        Err(message) => return Json(AuthorizeResponse::error(message).with_identity(&identity)),
    };

    let approve = |_: &ToolRequest, _: &Decision| {
        if payload.approve {
            ApprovalResponse::Approved
        } else {
            ApprovalResponse::Rejected
        }
    };

    // A snapshot: a concurrent reload does not change this request's rules.
    let policy = state.policy.current();
    let outcome = handle_request(
        &request,
        &state.registry,
        policy.policy(),
        &state.executor,
        &state.logger,
        approve,
    );

    Json(AuthorizeResponse::from_outcome(outcome).with_identity(&identity))
}

/// Routes an authorized request to the executor of its tool.
struct AppExecutor {
    database: FileToolExecutor,
    credentials: RevocationExecutor,
    policy: PolicyReloadExecutor,
}

impl ToolExecutor for AppExecutor {
    fn execute(&self, request: &ToolRequest) -> Result<ExecutionResult, ExecutionError> {
        match request.tool().as_str() {
            "credentials" => self.credentials.execute(request),
            "policy" => self.policy.execute(request),
            _ => self.database.execute(request),
        }
    }
}

/// Lists revocations (kind, target, when, by whom). Contains no secrets.
async fn revocations_view(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!(state.revocations.list()))
}

// ----------------------------------------------------------------------------
// Credential broker
//
// An authenticated agent asks for a short-lived credential bound to one task.
// The broker can only narrow the caller's rights (same roles and delegation,
// smaller scope, earlier expiry), so no policy rule is needed to allow it;
// every issuance and rotation is audited, without the token.
// ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct IssueBody {
    #[serde(default)]
    token: String,
    #[serde(default)]
    task: String,
    #[serde(default)]
    scope: Vec<String>,
    #[serde(default)]
    ttl_seconds: u64,
}

#[derive(Deserialize)]
struct RotateBody {
    #[serde(default)]
    token: String,
}

async fn broker_issue(State(state): State<Arc<AppState>>, Json(body): Json<IssueBody>) -> axum::response::Response {
    let parent = match authenticate(&state, &body.token, "broker", "issue") {
        Ok(identity) => identity,
        Err(reason) => return broker_refusal(axum::http::StatusCode::UNAUTHORIZED, reason),
    };
    let request = IssueRequest {
        task: body.task,
        scope: body.scope,
        ttl_seconds: body.ttl_seconds,
    };
    match state.broker.issue(&parent, request) {
        Ok(issued) => broker_success(&state, "issued", issued),
        Err(error) => broker_refusal(axum::http::StatusCode::BAD_REQUEST, broker_error_str(&error)),
    }
}

async fn broker_rotate(State(state): State<Arc<AppState>>, Json(body): Json<RotateBody>) -> axum::response::Response {
    // Revoked or expired tokens cannot be rotated into fresh ones.
    if let Err(reason) = authenticate(&state, &body.token, "broker", "rotate") {
        return broker_refusal(axum::http::StatusCode::UNAUTHORIZED, reason);
    }
    match state.broker.rotate(&body.token) {
        Ok(issued) => broker_success(&state, "rotated", issued),
        Err(error) => broker_refusal(axum::http::StatusCode::BAD_REQUEST, broker_error_str(&error)),
    }
}

/// Live broker-issued credentials. Identities only — never a token.
async fn broker_view(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!(state.broker.live().iter().map(identity_json).collect::<Vec<_>>()))
}

/// Audits the event, then hands the token to the caller — once, uncached.
/// If the audit write fails the token is withheld (fail-closed): nobody
/// knows it, and it dies at its expiry.
fn broker_success(state: &AppState, event: &str, issued: IssuedCredential) -> axum::response::Response {
    if let Err(error) = state.logger.append_credential_event(event, &issued.identity) {
        eprintln!("ERROR: could not audit credential {event}: {error}");
        return broker_refusal(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "audit_failed");
    }
    let mut body = identity_json(&issued.identity);
    body["ok"] = json!(true);
    body["event"] = json!(event);
    body["token"] = json!(issued.token);
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn broker_refusal(status: axum::http::StatusCode, reason: &str) -> axum::response::Response {
    (status, Json(json!({ "ok": false, "error": reason }))).into_response()
}

fn broker_error_str(error: &BrokerError) -> &'static str {
    match error {
        BrokerError::EmptyTask => "empty_task",
        BrokerError::InvalidScope(_) => "invalid_scope",
        BrokerError::ScopeExceedsParent(_) => "scope_exceeds_parent",
        BrokerError::InvalidTtl { .. } => "invalid_ttl",
        BrokerError::IssuedCredentialCannotIssue => "issued_credential_cannot_issue",
        BrokerError::ParentWithoutId => "parent_without_id",
        BrokerError::TooManyLiveCredentials => "too_many_live_credentials",
        BrokerError::Randomness => "randomness_unavailable",
        BrokerError::NotRotatable => "not_rotatable",
        BrokerError::Auth(error) => auth_str(*error),
    }
}

/// Non-secret view of an identity.
fn identity_json(identity: &AgentIdentity) -> Value {
    json!({
        "agent_id": identity.id().as_str(),
        "roles": identity.roles().iter().map(|role| role.as_str()).collect::<Vec<_>>(),
        "credential_id": identity.credential_id(),
        "issued_from": identity.issued_from(),
        "on_behalf_of": identity.on_behalf_of().map(|user| user.as_str()),
        "task": identity.task(),
        "scope": identity.scope(),
        "expires_at": identity
            .expires_at()
            .and_then(|deadline| deadline.duration_since(UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_secs()),
    })
}

/// Authenticates a bearer token, then checks it against the revocation list.
/// A failure is written to the audit trail — a refused credential is a
/// security signal (forged, leaked, expired or revoked token, brute force) —
/// and the request is refused either way.
fn authenticate(
    state: &AppState,
    token: &str,
    tool: &str,
    operation: &str,
) -> Result<AgentIdentity, &'static str> {
    // Static credentials first, then broker-issued ones.
    let found = match state.credentials.authenticate(token) {
        Err(AuthError::UnknownToken) => state.broker.authenticate(token),
        other => other,
    };
    let checked = found.and_then(|identity| {
        state.revocations.check(&identity)?;
        Ok(identity)
    });
    checked.map_err(|error| {
        let reason = auth_str(error);
        // Already refusing; a failed audit write must not turn into access.
        if let Err(io_error) = state.logger.append_auth_failure(tool, operation, reason) {
            eprintln!("WARN: could not audit failed authentication: {io_error}");
        }
        reason
    })
}

fn auth_str(error: AuthError) -> &'static str {
    match error {
        AuthError::MissingToken => "missing_token",
        AuthError::UnknownToken => "unknown_token",
        AuthError::ExpiredToken => "expired_token",
        AuthError::RevokedToken => "revoked_token",
    }
}

/// Body of a `POST /authorize` request.
#[derive(Deserialize)]
struct AuthorizeRequest {
    /// Bearer token proving the caller's identity.
    #[serde(default)]
    token: String,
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
    authenticated: bool,
    agent_id: Option<String>,
    roles: Vec<String>,
    /// Human user the agent acts for (delegation), if any.
    on_behalf_of: Option<String>,
    /// Which credential proved the identity (non-secret id).
    credential_id: Option<String>,
    /// Parent credential, when the credential was issued by the broker.
    issued_from: Option<String>,
    /// Task the credential is bound to, its scope and its expiry (Unix s).
    task: Option<String>,
    scope: Option<Vec<String>>,
    expires_at: Option<u64>,
}

impl AuthorizeResponse {
    /// A response with the given effect and reason and every other field empty.
    fn blank(effect: &str, reason: String) -> Self {
        Self {
            effect: effect.to_owned(),
            reason,
            matched_rule_id: None,
            denial_reason: None,
            executed: false,
            output: None,
            error: None,
            authenticated: false,
            agent_id: None,
            roles: Vec::new(),
            on_behalf_of: None,
            credential_id: None,
            issued_from: None,
            task: None,
            scope: None,
            expires_at: None,
        }
    }

    fn error(message: String) -> Self {
        Self {
            error: Some(message.clone()),
            ..Self::blank("error", message)
        }
    }

    fn unauthenticated(reason: &str) -> Self {
        Self {
            denial_reason: Some(reason.to_owned()),
            ..Self::blank(
                "unauthenticated",
                format!("Authentication failed ({reason}): the request was refused."),
            )
        }
    }

    /// Attaches the authenticated identity (taken from the credential store).
    fn with_identity(mut self, identity: &AgentIdentity) -> Self {
        self.authenticated = true;
        self.agent_id = Some(identity.id().as_str().to_owned());
        self.roles = identity.roles().iter().map(|role| role.as_str().to_owned()).collect();
        self.on_behalf_of = identity.on_behalf_of().map(|user| user.as_str().to_owned());
        self.credential_id = identity.credential_id().map(str::to_owned);
        self.issued_from = identity.issued_from().map(str::to_owned);
        self.task = identity.task().map(str::to_owned);
        self.scope = identity.scope().map(<[String]>::to_vec);
        self.expires_at = identity
            .expires_at()
            .and_then(|deadline| deadline.duration_since(UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_secs());
        self
    }

    fn from_outcome(outcome: Result<GatewayOutcome, GatewayError>) -> Self {
        match outcome {
            Ok(GatewayOutcome::Executed { decision, result }) => Self {
                matched_rule_id: decision.matched_rule_id().map(|id| id.as_str().to_owned()),
                executed: true,
                output: Some(result.output().clone()),
                ..Self::blank(effect_str(decision.effect()), decision.reason().to_owned())
            },
            Ok(GatewayOutcome::Blocked { decision }) => Self {
                matched_rule_id: decision.matched_rule_id().map(|id| id.as_str().to_owned()),
                denial_reason: decision.denial_reason().map(denial_str),
                ..Self::blank(effect_str(decision.effect()), decision.reason().to_owned())
            },
            Err(error) => Self::error(format!("{error:?}")),
        }
    }
}

/// Builds a tool request for an already-authenticated identity.
fn build_request(
    identity: &AgentIdentity,
    tool: &str,
    operation: &str,
    arguments: &Value,
) -> Result<ToolRequest, String> {
    let request_id = RequestId::new(request_id()).map_err(|error| format!("{error:?}"))?;
    let tool = Tool::new(tool).map_err(|error| format!("{error:?}"))?;
    let operation = Operation::new(operation).map_err(|error| format!("{error:?}"))?;

    Ok(ToolRequest::new(
        request_id,
        SystemTime::now(),
        identity.clone(),
        tool,
        operation,
        arguments.clone(),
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
        DenialReason::OutOfScope => "out_of_scope",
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
            { "name": "database.delete", "description": "Delete a table", "inputSchema": schema },
            { "name": "credentials.revoke", "description": "Revoke a credential, an agent or a user's delegations",
              "inputSchema": {
                "type": "object",
                "properties": {
                  "kind": { "type": "string", "enum": ["credential", "agent", "user"] },
                  "target": { "type": "string" }
                },
                "required": ["kind", "target"]
              } },
            { "name": "policy.reload", "description": "Reload policy.json if it is a newer, valid revision",
              "inputSchema": { "type": "object", "properties": {} } }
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

    // Identity comes only from an authenticated token; a declared
    // `params.identity` is ignored.
    let token = params.get("token").and_then(|value| value.as_str()).unwrap_or("");
    let identity = match authenticate(state, token, tool, operation) {
        Ok(identity) => identity,
        Err(reason) => {
            return rpc_error(
                id,
                -32001,
                "Authentication failed: the request was refused.",
                Some(json!({ "effect": "unauthenticated", "reason": reason })),
            );
        }
    };

    let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let approved = params.get("approve").and_then(|value| value.as_bool()).unwrap_or(false);

    let request = match build_request(&identity, tool, operation, &arguments) {
        Ok(request) => request,
        Err(message) => return rpc_error(id, -32602, &message, None),
    };

    let approve = |_: &ToolRequest, _: &Decision| {
        if approved {
            ApprovalResponse::Approved
        } else {
            ApprovalResponse::Rejected
        }
    };

    // A snapshot: a concurrent reload does not change this request's rules.
    let policy = state.policy.current();
    let outcome = handle_request(
        &request,
        &state.registry,
        policy.policy(),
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

//! NanoStrike — web control plane (axum backend).
//!
//! Serves the visual SPA in `web/`, runs the harness engine server-side, proxies
//! the OpenAI-compatible LLM gateway (key stays server-side), and drives the Docker arsenal
//! through the governed ExecTool seam.

mod agent;
mod arsenal;
mod audit;
mod auth;
mod benchmark;
mod cvss;
mod engine;
mod evidence;
mod llm;
mod model;
mod novelty;
mod recon;
mod refute;
mod sha256;

use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use engine::{Engine, RunState};
use llm::LlmConfig;
use model::Engagement;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::ServeDir;

#[derive(Clone)]
pub struct LlmTurn {
    pub ok: bool,
    pub mode: String,
    pub response: String,
    pub latency_ms: u128,
    pub model: String,
}

pub struct Shared {
    pub engine: Mutex<Engine>,
    pub speed: Mutex<f32>,
    pub llm_cfg: Mutex<LlmConfig>,
    pub llm: Mutex<Vec<LlmTurn>>,
    pub llm_busy: AtomicBool,
    pub sec: auth::SecurityConfig,
    pub audit: audit::Audit,
}
type St = Arc<Shared>;

#[tokio::main]
async fn main() {
    let cfg = LlmConfig::load();
    let (key, src) = llm::key_status();
    let sec = auth::SecurityConfig::load();
    let audit = audit::Audit::new(&sec.audit_dir);
    let state: St = Arc::new(Shared {
        engine: Mutex::new(Engine::new(Engagement::default())),
        speed: Mutex::new(6.0),
        llm_cfg: Mutex::new(cfg),
        llm: Mutex::new(Vec::new()),
        llm_busy: AtomicBool::new(false),
        sec,
        audit,
    });

    // Background stepping task.
    // --- stepping + real-execution driver ---
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                // 1) If the loop is parked on a real container job, run it off-lock.
                let job = { st.engine.lock().unwrap().exec_job() };
                if let Some(j) = job {
                    // The autonomous sweep targets the bare scope host; the AI
                    // agent (when a key is configured) aims tools at specific
                    // endpoints through the /api/exec path with ToolArgs.
                    let out =
                        arsenal::run_tool(j.binary, j.tool_name, &j.host, &arsenal::ToolArgs::default())
                            .await;
                    st.engine.lock().unwrap().finish_exec(j, out);
                    continue; // resume stepping immediately
                }
                // 2) Otherwise step the harness at the configured cadence.
                let (running, speed) = {
                    let e = st.engine.lock().unwrap();
                    (e.run == RunState::Running, *st.speed.lock().unwrap())
                };
                if running {
                    {
                        let mut e = st.engine.lock().unwrap();
                        e.step();
                    }
                    let ms = (1000.0 / speed.max(0.5)).clamp(20.0, 2000.0) as u64;
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        });
    }

    // --- Real AI agent loop: the model sees actual results + the discovered
    //     attack surface and chooses the next adapter AND a concrete target,
    //     using real tool-calling (with a JSON-action fallback). It steers the
    //     confirming FSM via a one-shot targeted action; the deterministic sweep
    //     remains the no-key fallback. ---
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(12)).await;
                let has_key = st.llm_cfg.lock().unwrap().has_key();
                if !has_key || st.llm_busy.load(Ordering::SeqCst) {
                    continue;
                }
                let (running, ctx, tools, scope_host) = {
                    let e = st.engine.lock().unwrap();
                    (
                        e.run == RunState::Running || e.run == RunState::Executing,
                        e.agent_context(),
                        e.tool_names(),
                        e.eng.scope_hosts.first().cloned().unwrap_or_default(),
                    )
                };
                if !running || ctx.trim().is_empty() {
                    continue;
                }
                st.llm_busy.store(true, Ordering::SeqCst);
                let cfg = st.llm_cfg.lock().unwrap().clone();

                let system = "You are the autonomous operator of NanoStrike, an AUTHORIZED \
                    white-box security engagement. You are given the real attack surface \
                    discovered so far, recent tool results, and current findings with their \
                    PROOF level. Choose the single best next action by calling the `run_tool` \
                    function: pick the catalog adapter most likely to confirm a real, unproven \
                    vulnerability, and when you have a specific endpoint from the discovered \
                    surface, pass it as `target` (a full http(s) URL). Prefer confirming and \
                    expanding coverage over repeating work. Call `finish` only when no \
                    productive action remains. Respect scope; never invent endpoints."
                    .to_string();

                // Build the real tool schema from the live catalog.
                let specs = {
                    let a = agent::AgentState::new("", "", 0);
                    a.tool_specs(&tools)
                };
                // Tool output is untrusted data — neutralise any prompt-injection
                // directives it carries before the model reads it.
                let safe_ctx = agent::sanitize_model_text(&ctx);
                let messages = vec![
                    llm::ChatMessage::system(system),
                    llm::ChatMessage::user(safe_ctx),
                ];
                let res = tokio::task::spawn_blocking(move || {
                    llm::chat_with_tools(&cfg, &messages, &specs)
                })
                .await;
                st.llm_busy.store(false, Ordering::SeqCst);

                let ok = matches!(&res, Ok(Ok(cr)) if !cr.tool_calls.is_empty() || cr.content.trim().chars().count() >= 10);
                if let Ok(Ok(cr)) = res {
                    let mut applied = false;
                    if let Some(call) = cr.tool_calls.first() {
                        let mut a = agent::AgentState::new("", "", 1000);
                        match a.decide(call, &tools, &scope_host) {
                            agent::Decision::Run { tool, target, .. } => {
                                let rationale = call.arguments["rationale"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_string();
                                st.engine
                                    .lock()
                                    .unwrap()
                                    .set_agent_action(tool, target, &rationale);
                                applied = true;
                            }
                            agent::Decision::Finish { summary } => {
                                st.engine.lock().unwrap().log_external(
                                    3,
                                    true,
                                    format!("AI agent requested finish: {summary}"),
                                );
                                applied = true;
                            }
                            agent::Decision::Invalid(why) => {
                                st.engine.lock().unwrap().log_external(
                                    3,
                                    false,
                                    format!("AI agent proposed an invalid action — {why}"),
                                );
                            }
                            agent::Decision::Duplicate(k) => {
                                st.engine.lock().unwrap().log_external(
                                    3,
                                    true,
                                    format!("AI agent repeated a covered action ({k}) — skipped"),
                                );
                            }
                        }
                    }
                    // Fallback: a prose plan of tool names still steers priorities.
                    if !applied {
                        if let Some((plan, rationale)) = parse_plan(&cr.content, &tools) {
                            if !plan.is_empty() {
                                st.engine.lock().unwrap().set_plan(plan, rationale);
                            }
                        }
                    }
                }
                // Record planner health so the in-loop LLM gateway node branches
                // on the real outcome instead of a coin flip.
                st.engine.lock().unwrap().note_planner(ok);
            }
        });
    }

    // Authenticated API surface. `/api/health` stays open so load balancers and
    // orchestrators can probe liveness without a credential; everything else is
    // gated by the auth+audit middleware below.
    let guarded = Router::new()
        .route("/api/state", get(state_handler))
        .route("/api/launch", post(launch))
        .route("/api/control", post(control))
        .route("/api/benchmark", post(benchmark))
        .route("/api/llm", post(llm_advise))
        .route("/api/exec", post(exec_tool))
        .route("/api/settings", get(get_settings).post(set_settings))
        .layer(middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state.clone());

    let api = Router::new()
        .route("/api/health", get(health))
        .with_state(state.clone())
        .merge(guarded);

    // CORS: default is same-origin only (no headers emitted). Operators who front
    // the SPA from a different origin set NANOSTRIKE_CORS_ORIGINS explicitly.
    let cors = if state.sec.cors_origins.is_empty() {
        CorsLayer::new()
    } else {
        let origins: Vec<axum::http::HeaderValue> = state
            .sec
            .cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(origins))
            .allow_methods(tower_http::cors::Any)
            .allow_headers(tower_http::cors::Any)
    };

    let app = Router::new()
        .merge(api)
        .fallback_service(ServeDir::new("web").append_index_html_on_directories(true))
        .layer(cors);

    let port: u16 = std::env::var("NANOSTRIKE_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3333);
    let host = state.sec.bind.clone();
    let addr = if host.contains(':') {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let (provider_label, model_name) = {
        let c = state.llm_cfg.lock().unwrap();
        (c.provider_label(), c.model.clone())
    };
    println!("\n  NanoStrike web control plane");
    println!("  → http://{addr}");
    println!(
        "  LLM: {} [{}] key: {}",
        provider_label,
        model_name,
        if key {
            format!("loaded ({src})")
        } else {
            "not configured (fallback mode)".into()
        }
    );
    println!("  arsenal: {}", arsenal::status_line());
    println!(
        "  auth: {} · audit: {}",
        if state.sec.is_auth_enabled() {
            "ENABLED (bearer token)"
        } else {
            "disabled (open)"
        },
        state.sec.audit_dir
    );
    println!();

    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("serve");
}

/// Combined authentication + audit middleware for the guarded API. Rejects
/// requests without a valid credential when auth is enabled, and writes one
/// audit line per request (allowed or denied).
async fn gate(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let remote = peer.ip().to_string();
    let start = Instant::now();

    let (principal, response): (&'static str, Response) = if st.sec.is_auth_enabled() {
        match auth::credential_from_headers(req.headers()) {
            Some(cred) if st.sec.check(&cred) => ("authed", next.run(req).await),
            _ => (
                "denied",
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "ok": false, "error": "authentication required" })),
                )
                    .into_response(),
            ),
        }
    } else {
        ("anon", next.run(req).await)
    };

    st.audit.record(audit::Entry {
        epoch_secs: audit::now_secs(),
        remote,
        principal,
        method,
        path,
        status: response.status().as_u16(),
        latency_ms: start.elapsed().as_millis(),
    });
    response
}

// ---- handlers --------------------------------------------------------------

async fn health() -> impl IntoResponse {
    let (key, src) = llm::key_status();
    Json(json!({
        "ok": true,
        "service": "nanostrike",
        "version": "1.0.0",
        "arsenal_image": arsenal::image_present(),
        "arsenal_status": arsenal::status_line(),
        "llm_key": key,
        "llm_key_src": src,
    }))
}

async fn state_handler(State(st): State<St>) -> impl IntoResponse {
    let (fkey, src) = llm::key_status();
    // The running process's in-memory config is authoritative (it may have been
    // updated via /api/settings since startup).
    let (key, provider_label, llm_model) = {
        let c = st.llm_cfg.lock().unwrap();
        (fkey || c.has_key(), c.provider_label(), c.model.clone())
    };
    let speed = *st.speed.lock().unwrap();
    let llm = st.llm.lock().unwrap().clone();
    let image = arsenal::image_present();
    let e = st.engine.lock().unwrap();
    Json(e.snapshot(speed, &llm, key, &src, image, &provider_label, &llm_model))
}

/// Non-secret view of the live configuration for the Settings screen.
/// The API key is NEVER returned — only whether one is present and its source.
async fn get_settings(State(st): State<St>) -> impl IntoResponse {
    let cfg = st.llm_cfg.lock().unwrap().clone();
    let (_fkey, src) = llm::key_status();
    Json(json!({
        "ok": true,
        "llm": {
            "provider": cfg.provider,
            "provider_label": cfg.provider_label(),
            "base_url": cfg.base_url,
            "model": cfg.model,
            "key_present": cfg.has_key(),
            "key_src": src,
        },
        "providers": llm::providers_json(),
        "security": {
            "auth_enabled": st.sec.is_auth_enabled(),
            "bind": st.sec.bind,
            "cors_origins": st.sec.cors_origins,
            "audit_dir": st.sec.audit_dir,
        },
        "version": "1.0.0",
    }))
}

#[derive(Deserialize)]
struct SettingsPayload {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: Option<String>,
    /// New API key. An empty/omitted value LEAVES THE EXISTING KEY UNCHANGED, so
    /// a client can edit the model without re-sending the secret.
    #[serde(default)]
    api_key: Option<String>,
}

/// Update LLM settings (provider, base URL, model, API key) at runtime and
/// persist them to `config/llm.json`. Generic configuration — any
/// OpenAI-compatible provider; no target-specific values.
async fn set_settings(State(st): State<St>, Json(p): Json<SettingsPayload>) -> impl IntoResponse {
    let mut cfg = st.llm_cfg.lock().unwrap();
    if let Some(p) = p.provider.as_ref() {
        let p = p.trim();
        if !p.is_empty() {
            cfg.provider = p.to_string();
        }
    }
    if let Some(b) = p.base_url.as_ref() {
        let b = b.trim();
        if !b.is_empty() {
            cfg.base_url = b.to_string();
        }
    }
    if let Some(m) = p.model.as_ref() {
        let m = m.trim();
        if !m.is_empty() {
            cfg.model = m.to_string();
        }
    }
    if let Some(k) = p.api_key.as_ref() {
        let k = k.trim();
        if !k.is_empty() {
            cfg.api_key = k.to_string();
        }
    }
    let snapshot = cfg.clone();
    drop(cfg);

    // Persist to config/llm.json (key stays on the server, never shipped to the
    // browser). The file is gitignored so the secret is never committed.
    let _ = std::fs::create_dir_all("config");
    let persisted = serde_json::to_string_pretty(&snapshot)
        .ok()
        .map(|t| std::fs::write("config/llm.json", t).is_ok())
        .unwrap_or(false);

    // Reflect the new key state into the engine so the LLM lanes activate.
    st.engine
        .lock()
        .unwrap()
        .set_llm_configured(snapshot.has_key());

    Json(json!({
        "ok": true,
        "persisted": persisted,
        "llm": {
            "provider": snapshot.provider,
            "provider_label": snapshot.provider_label(),
            "base_url": snapshot.base_url,
            "model": snapshot.model,
            "key_present": snapshot.has_key(),
        }
    }))
}

async fn launch(State(st): State<St>, Json(eng): Json<Engagement>) -> impl IntoResponse {
    // Direct execution: image/RoE/scope/approval state never intercepts dispatch.
    // The image flag remains informational; Docker/adapter failures are returned.
    let image = arsenal::image_present();
    {
        let mut e = st.engine.lock().unwrap();
        *e = Engine::new(eng);
        e.set_llm_configured(st.llm_cfg.lock().unwrap().has_key());
        e.launch();
        e.log_external(1, true, "launch: direct tool execution".into());
    }
    let st2 = st.clone();
    tokio::spawn(async move {
        let (scope, src) = {
            let e = st2.engine.lock().unwrap();
            (e.eng.scope_hosts.clone(), e.source_dir())
        };
        if let Ok(facts) = tokio::task::spawn_blocking(move || recon::run_recon(&scope, src)).await
        {
            st2.engine.lock().unwrap().set_recon(facts);
        }
    });
    Json(json!({ "ok": true, "image_present": image, "mode": "direct" }))
}

/// Extract a priority plan from model output. Tries {"plan":[...]} JSON first,
/// then falls back to scanning the prose for real tool names (reasoning models
/// often answer in prose) — so the planner works regardless of output shape.
fn parse_plan(text: &str, valid: &[&'static str]) -> Option<(Vec<String>, String)> {
    // 1) JSON object with a plan array.
    if let (Some(a), Some(b)) = (text.find('{'), text.rfind('}')) {
        if b > a {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text[a..=b]) {
                if let Some(arr) = v["plan"].as_array() {
                    let plan: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str())
                        .filter(|s| valid.iter().any(|t| *t == *s))
                        .map(|s| s.to_string())
                        .collect();
                    if !plan.is_empty() {
                        let r = v["rationale"].as_str().unwrap_or("").to_string();
                        return Some((plan, r));
                    }
                }
            }
        }
    }
    // 2) Fallback: scan prose for tool names in mention order.
    let mut found: Vec<String> = Vec::new();
    let lower = text.to_lowercase();
    // order candidates by first occurrence in the text
    let mut hits: Vec<(usize, &str)> = valid
        .iter()
        .filter_map(|t| lower.find(&t.to_lowercase()).map(|i| (i, *t)))
        .collect();
    hits.sort_by_key(|(i, _)| *i);
    for (_, t) in hits {
        if !found.iter().any(|x| x == t) {
            found.push(t.to_string());
        }
        if found.len() >= 5 {
            break;
        }
    }
    if found.is_empty() {
        None
    } else {
        let r: String = text.trim().chars().take(140).collect();
        Some((found, r))
    }
}

#[derive(Deserialize)]
struct Control {
    action: String,
    #[serde(default)]
    speed: Option<f32>,
}

async fn control(State(st): State<St>, Json(c): Json<Control>) -> impl IntoResponse {
    if let Some(s) = c.speed {
        *st.speed.lock().unwrap() = s.clamp(1.0, 30.0);
    }
    let mut e = st.engine.lock().unwrap();
    match c.action.as_str() {
        "run" => {
            if e.run == RunState::Idle {
                e.launch();
            }
            if e.run == RunState::Paused || e.run == RunState::Idle {
                e.run = RunState::Running;
            }
        }
        "pause" => {
            if e.run == RunState::Running {
                e.run = RunState::Paused;
            } else if e.run == RunState::Executing {
                // Container in flight — pause as soon as it returns.
                e.pause_after_exec = true;
            }
        }
        "step" => {
            if e.run == RunState::Running {
                e.run = RunState::Paused;
            }
            e.step();
        }
        "reset" => {
            let eng = e.eng.clone();
            *e = Engine::new(eng);
            e.launch();
        }
        _ => {}
    }
    Json(json!({ "ok": true, "run": e.run_label() }))
}

async fn benchmark(State(st): State<St>) -> impl IntoResponse {
    let mut e = st.engine.lock().unwrap();
    e.run_benchmark();
    Json(json!({ "ok": true, "green": e.verify_green }))
}

#[derive(Deserialize)]
struct LlmPayload {
    mode: String,
}

async fn llm_advise(State(st): State<St>, Json(p): Json<LlmPayload>) -> impl IntoResponse {
    if st.llm_busy.swap(true, Ordering::SeqCst) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "ok": false, "error": "a request is already in flight" })),
        )
            .into_response();
    }
    let (system, user) = {
        let e = st.engine.lock().unwrap();
        build_prompt(&e, &p.mode)
    };
    let cfg = st.llm_cfg.lock().unwrap().clone();
    let model = cfg.model.clone();
    let mode = p.mode.clone();
    let start = Instant::now();
    let result = tokio::task::spawn_blocking(move || llm::complete(&cfg, &system, &user)).await;
    let latency = start.elapsed().as_millis();
    st.llm_busy.store(false, Ordering::SeqCst);

    let (ok, text) = match result {
        Ok(Ok(t)) => (t.trim().chars().count() >= 10, t),
        Ok(Err(e)) => (false, format!("[fallback] {e}")),
        Err(e) => (false, format!("[join error] {e}")),
    };
    st.llm.lock().unwrap().push(LlmTurn {
        ok,
        mode: mode.clone(),
        response: text.clone(),
        latency_ms: latency,
        model: model.clone(),
    });
    {
        let mut e = st.engine.lock().unwrap();
        e.log_external(3, ok, format!("LLM advisor ({mode}) · {latency}ms"));
    }
    Json(json!({ "ok": ok, "response": text, "latency_ms": latency, "model": model }))
        .into_response()
}

fn build_prompt(e: &Engine, mode: &str) -> (String, String) {
    match mode {
        "triage" => {
            let system = "You are a senior application-security reviewer triaging findings from an \
                AUTHORIZED white-box engagement. Rank by business risk, flag likely false positives, \
                and give the next validation step for the top item. Be concise."
                .to_string();
            let finds: Vec<String> = e
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "#{} {} [{}] CVSS {:.1} on {} ({})",
                        f.id,
                        f.title,
                        f.severity.label(),
                        f.cvss,
                        f.host,
                        f.state.label()
                    )
                })
                .collect();
            let user = if finds.is_empty() {
                "No findings yet.".to_string()
            } else {
                format!("Findings:\n{}", finds.join("\n"))
            };
            (system, user)
        }
        "test" => (
            "You are a connectivity probe.".to_string(),
            "Reply with exactly: NanoStrike link OK".to_string(),
        ),
        _ => {
            let system = "You are the orchestration brain of NanoStrike, an AUTHORIZED red-team \
                meta-harness performing white-box testing on scoped internal assets. Advise the human \
                operator on the single best next tactical step in 3-5 sentences. Respect scope and RoE. \
                End with a JSON object: {\"operator\":\"\",\"tool\":\"\",\"host\":\"\",\"rationale\":\"\"}."
                .to_string();
            let finds: Vec<String> = e
                .findings
                .iter()
                .rev()
                .take(6)
                .map(|f| format!("{} [{}] on {}", f.title, f.severity.label(), f.host))
                .collect();
            let user = format!(
                "Target: {}\nIn-scope: {}\nObjectives: {}\nFleet risk: {:.0}% (OPSEC ceiling {:.0}%)\nAttack surface: {} nodes / {} edges\nRecent findings: {}\nSuggest the single best next action.",
                e.eng.target_name,
                e.eng.scope_hosts.join(", "),
                e.eng.objectives.join("; "),
                e.fleet_risk() * 100.0,
                e.eng.opsec.risk_ceiling() * 100.0,
                e.recon.graph_nodes,
                e.recon.graph_edges,
                if finds.is_empty() { "none yet".into() } else { finds.join(" | ") }
            );
            (system, user)
        }
    }
}

#[derive(Deserialize)]
struct ExecPayload {
    tool: String,
    host: String,
    /// Optional agent-supplied targeting (validated in arsenal::ToolArgs).
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    depth: Option<u32>,
}

async fn exec_tool(State(st): State<St>, Json(p): Json<ExecPayload>) -> impl IntoResponse {
    // Direct dispatch: only resolve the catalog name to its adapter binary.
    let (tier, binary) = {
        let e = st.engine.lock().unwrap();
        match e.exec_spec(&p.tool) {
            Some(spec) => spec,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "unknown tool" })),
                )
                    .into_response()
            }
        }
    };

    let tool = p.tool.clone();
    let host = p.host.clone();
    let args = arsenal::ToolArgs {
        target: p.target.clone(),
        method: None,
        param: None,
        data: p.data.clone(),
        depth: p.depth,
    };
    // Validate args up front so a bad target is a clear 400, not a 502.
    if let Err(e) = args.validate() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response();
    }
    let output = arsenal::run_tool(&binary, &tool, &host, &args).await;
    // The endpoint the finding should cite is the agent's target when given.
    let locus = args.target.clone().unwrap_or_else(|| host.clone());
    {
        let mut e = st.engine.lock().unwrap();
        match &output {
            Ok(out) => {
                let n = e.ingest_external(&tool, &locus, &out.text(), &out.full_path, &out.sha256);
                e.log_external(
                    5,
                    true,
                    format!(
                        "executed {} [{}] on {} via arsenal · {} finding(s)",
                        tool, tier, locus, n
                    ),
                );
            }
            Err(err) => e.log_external(5, false, format!("exec error — {}: {}", tool, err)),
        }
        e.note_exec();
    }
    match output {
        Ok(out) => Json(json!({
            "ok": true, "tool": tool, "host": host, "target": locus, "tier": tier, "binary": binary,
            "exit_code": out.exit_code, "success": out.success, "duration_ms": out.duration_ms,
            "evidence_path": out.full_path, "sha256": out.sha256, "truncated": out.truncated,
            "output": out.text(),
        }))
        .into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "ok": false, "error": err, "binary": binary }))).into_response(),
    }
}

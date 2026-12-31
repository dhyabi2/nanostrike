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
mod ledger;
mod llm;
mod model;
mod novelty;
mod recon;
mod refute;
mod sha256;

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{
        sse::{Event as SseEvent, KeepAlive, Sse},
        IntoResponse, Json, Response,
    },
    routing::{get, post},
    Router,
};
use std::collections::HashMap;
use std::convert::Infallible;
use tokio::sync::broadcast;
use tokio_stream::{wrappers::BroadcastStream, StreamExt};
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
    /// Live event bus for Server-Sent Events (GET /api/events). Each message is
    /// a pre-serialized JSON object with a `type` field.
    pub events: broadcast::Sender<String>,
}
type St = Arc<Shared>;

/// Publish one live event to any connected SSE clients. Best-effort: a send
/// error only means no subscribers, which is fine.
fn emit(tx: &broadcast::Sender<String>, typ: &str, mut data: serde_json::Value) {
    if let Some(obj) = data.as_object_mut() {
        obj.insert("type".into(), json!(typ));
        obj.insert("ts".into(), json!(audit::now_secs()));
    }
    let _ = tx.send(data.to_string());
}

/// Diff the engine's findings against `last` (id → "state|proof") and emit a
/// finding.created for new ids and finding.state_changed for transitions.
fn emit_finding_events(st: &St, last: &mut HashMap<u32, String>) {
    let brief = { st.engine.lock().unwrap().findings_brief() };
    for f in &brief {
        let id = f["id"].as_u64().unwrap_or(0) as u32;
        let key = format!(
            "{}|{}",
            f["state"].as_str().unwrap_or(""),
            f["proof"].as_str().unwrap_or("")
        );
        match last.get(&id) {
            None => {
                emit(&st.events, "finding.created", f.clone());
                last.insert(id, key);
            }
            Some(prev) if *prev != key => {
                let mut v = f.clone();
                if let Some(o) = v.as_object_mut() {
                    o.insert("prev".into(), json!(prev));
                }
                emit(&st.events, "finding.state_changed", v);
                last.insert(id, key);
            }
            _ => {}
        }
    }
}

#[tokio::main]
async fn main() {
    let cfg = LlmConfig::load();
    let (key, src) = llm::key_status();
    let sec = auth::SecurityConfig::load();
    let audit = audit::Audit::new(&sec.audit_dir);
    let (events_tx, _rx0) = broadcast::channel::<String>(256);
    let state: St = Arc::new(Shared {
        engine: Mutex::new(Engine::new(Engagement::default())),
        speed: Mutex::new(6.0),
        llm_cfg: Mutex::new(cfg),
        llm: Mutex::new(Vec::new()),
        llm_busy: AtomicBool::new(false),
        sec,
        audit,
        events: events_tx,
    });

    // Background stepping task.
    // --- stepping + real-execution driver ---
    {
        let st = state.clone();
        tokio::spawn(async move {
            // Per-task memory for diffing live state into granular SSE events.
            let mut last_states: HashMap<u32, String> = HashMap::new();
            let mut last_node = String::new();
            // Bounded set of in-flight container executions. At the engine's
            // default cap of 1 this holds a single job and the loop is exactly
            // serial (today's behavior); a larger NANOSTRIKE_MAX_INFLIGHT runs
            // several independent adapters at once so one slow tool no longer
            // blocks the whole catalog. All engine state stays serialized by its
            // mutex; only the off-lock container runs overlap.
            let mut inflight: tokio::task::JoinSet<(
                engine::PendingExec,
                Result<arsenal::ToolOutput, String>,
            )> = tokio::task::JoinSet::new();
            loop {
                // 1) Launch any jobs the engine has queued but not yet started.
                //    The engine never queues more than max_inflight at once.
                let jobs = { st.engine.lock().unwrap().take_jobs() };
                for j in jobs {
                    let tick = { st.engine.lock().unwrap().tick };
                    emit(&st.events, "tool.started",
                        json!({ "tool": j.tool_name, "host": j.host, "tick": tick }));
                    // The autonomous sweep targets the bare scope host; the AI
                    // agent (when a key is configured) aims tools at specific
                    // endpoints through the /api/exec path with ToolArgs.
                    let jb = j.clone();
                    inflight.spawn(async move {
                        let out = arsenal::run_tool(
                            jb.binary, jb.tool_name, &jb.host, &arsenal::ToolArgs::default(),
                        )
                        .await;
                        (jb, out)
                    });
                }

                // 2) Drain finished jobs without blocking, so we can keep
                //    dispatching/confirming while other containers still run.
                let mut progressed = false;
                while let Some(res) = inflight.try_join_next() {
                    if let Ok((j, out)) = res {
                        let (ok, bytes) = match &out {
                            Ok(o) => (o.success, o.stdout.len() + o.stderr.len()),
                            Err(_) => (false, 0),
                        };
                        let (tool, host) = (j.tool_name, j.host.clone());
                        st.engine.lock().unwrap().finish_exec(j, out);
                        emit(&st.events, "tool.finished",
                            json!({ "tool": tool, "host": host, "ok": ok, "bytes": bytes }));
                        emit_finding_events(&st, &mut last_states);
                        progressed = true;
                    }
                    // A JoinError (task panic) just drops the slot; the (tool,host)
                    // stays uncovered and selectable, so it can be retried.
                }
                if progressed {
                    continue; // a slot freed — loop to dispatch/confirm at once
                }

                // 3) Step the harness at the configured cadence, or — when parked
                //    (in-flight set full / paused) — await the next completion
                //    instead of busy-polling (matches the old serial await).
                let (running, speed) = {
                    let e = st.engine.lock().unwrap();
                    (e.run == RunState::Running, *st.speed.lock().unwrap())
                };
                if running {
                    let node = {
                        let mut e = st.engine.lock().unwrap();
                        e.step();
                        e.node.id().to_string()
                    };
                    if node != last_node {
                        last_node = node.clone();
                        let brief = { st.engine.lock().unwrap().run_brief() };
                        emit(&st.events, "node", brief);
                    }
                    emit_finding_events(&st, &mut last_states);
                    let ms = (1000.0 / speed.max(0.5)).clamp(20.0, 2000.0) as u64;
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                } else if !inflight.is_empty() {
                    if let Some(Ok((j, out))) = inflight.join_next().await {
                        let (ok, bytes) = match &out {
                            Ok(o) => (o.success, o.stdout.len() + o.stderr.len()),
                            Err(_) => (false, 0),
                        };
                        let (tool, host) = (j.tool_name, j.host.clone());
                        st.engine.lock().unwrap().finish_exec(j, out);
                        emit(&st.events, "tool.finished",
                            json!({ "tool": tool, "host": host, "ok": ok, "bytes": bytes }));
                        emit_finding_events(&st, &mut last_states);
                    }
                } else {
                    // Even when idle, pick up findings produced by a manual
                    // /api/exec run so the stream stays live.
                    emit_finding_events(&st, &mut last_states);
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
                let (running, busy, ctx, tools, scope_host, gen0) = {
                    let e = st.engine.lock().unwrap();
                    (
                        e.run == RunState::Running || e.run == RunState::Executing,
                        // An action is already queued and not yet consumed by the
                        // engine. Asking the model again now is wasted: it would
                        // just re-propose the same in-flight (tool,target) every
                        // 12s (observed: sqli-probe re-picked ~20x during one
                        // 4-minute run). Gate on agent_next ONLY — NOT on
                        // pending_exec: while a tool runs we WANT the agent to
                        // queue its next pick so the engine runs the agent's
                        // choice next instead of falling back to the baseline
                        // sweep. One queued action at a time → no spam, agent
                        // steers every step.
                        e.agent_next.is_some(),
                        e.agent_context(),
                        e.tool_names(),
                        e.eng.scope_hosts.first().cloned().unwrap_or_default(),
                        e.gen,
                    )
                };
                if !running || busy || ctx.trim().is_empty() {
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

                // Generation fence (#83, sibling of #77). A relaunch (e.g. a
                // target rotation) may have replaced the engine while this
                // planner call was in flight. The decision below was computed
                // from the PREVIOUS target's surface and validated against the
                // PREVIOUS scope_host; applying set_agent_action now would make
                // the NEW scan dispatch a tool against the old, now out-of-scope
                // target (observed on the Vercel rotation: a prior app's
                // endpoint dispatched under the next app's scan). Discard the
                // stale result — the next tick recomputes from the live engine.
                // Not a dispatch gate: it only drops a planner action the engine
                // can no longer attribute to the current scan.
                if st.engine.lock().unwrap().gen != gen0 {
                    continue;
                }

                let ok = matches!(&res, Ok(Ok(cr)) if !cr.tool_calls.is_empty() || cr.content.trim().chars().count() >= 10);
                if let Ok(Ok(cr)) = res {
                    let mut applied = false;
                    // The model may return SEVERAL tool_calls in one response. We
                    // execute one agent action per tick, but must not let a leading
                    // Duplicate/Invalid call bury a valid one behind it: taking only
                    // tool_calls.first() silently dropped the rest, so a valid 2nd
                    // call was lost and the agent re-proposed it next tick as "not
                    // yet attempted" — burning ticks. Walk the calls in order and
                    // apply the FIRST actionable one (Run/Finish); skip over dup/
                    // invalid calls instead of giving up the whole tick on them.
                    for call in &cr.tool_calls {
                        let mut a = agent::AgentState::new("", "", 1000);
                        match a.decide(call, &tools, &scope_host) {
                            agent::Decision::Run { tool, target, .. } => {
                                let rationale = call.arguments["rationale"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_string();
                                emit(&st.events, "agent.step", json!({
                                    "step_type": "TOOL", "tool": tool, "target": target,
                                    "reason": rationale }));
                                st.engine
                                    .lock()
                                    .unwrap()
                                    .set_agent_action(tool, target, &rationale);
                                applied = true;
                                break;
                            }
                            agent::Decision::Finish { summary } => {
                                emit(&st.events, "agent.step",
                                    json!({ "step_type": "FINISH", "reason": summary }));
                                // The agent concluded the engagement: actually
                                // transition the run to Done (its `finish` tool is
                                // documented as "Stop the engagement"). Previously
                                // this only logged, so finish was a no-op and the
                                // scan ran until the baseline sweep completed.
                                st.engine.lock().unwrap().agent_finish(&summary);
                                applied = true;
                                break;
                            }
                            agent::Decision::Invalid(why) => {
                                emit(&st.events, "agent.step",
                                    json!({ "step_type": "INVALID", "reason": why }));
                                st.engine.lock().unwrap().log_external(
                                    3,
                                    false,
                                    format!("AI agent proposed an invalid action — {why}"),
                                );
                                // not actionable — try the next tool_call, if any
                            }
                            agent::Decision::Duplicate(k) => {
                                emit(&st.events, "agent.step",
                                    json!({ "step_type": "SKIP", "reason": k }));
                                st.engine.lock().unwrap().log_external(
                                    3,
                                    true,
                                    format!("AI agent repeated a covered action ({k}) — skipped"),
                                );
                                // already covered — try the next tool_call, if any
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
        .route("/api/evidence/:id", get(evidence_detail))
        .route("/api/reports/:id", get(report_detail))
        .route("/api/ledger", get(ledger_handler))
        .route("/api/settings", get(get_settings).post(set_settings))
        .layer(middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state.clone());

    let api = Router::new()
        .route("/api/health", get(health))
        // SSE lives on the open router because EventSource cannot send an
        // Authorization header; the handler authenticates itself (header or
        // ?token=) when auth is enabled.
        .route("/api/events", get(events_handler))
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

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    token: Option<String>,
}

/// Server-Sent Events stream of live engagement activity: tool.started,
/// tool.finished, finding.created, finding.state_changed, agent.step,
/// run.state, node. The browser uses EventSource with auto-reconnect; polling
/// remains a fallback. (There is no approval.requested event: direct execution
/// has no approval gate — see CLAUDE.md RULE 1.)
async fn events_handler(
    State(st): State<St>,
    Query(q): Query<EventsQuery>,
    headers: axum::http::HeaderMap,
) -> Response {
    if st.sec.is_auth_enabled() {
        let ok = auth::credential_from_headers(&headers)
            .map(|c| st.sec.check(&c))
            .unwrap_or(false)
            || q.token.as_deref().map(|t| st.sec.check(t)).unwrap_or(false);
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "authentication required" })),
            )
                .into_response();
        }
    }
    let rx = st.events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(data) => Some(Ok::<SseEvent, Infallible>(SseEvent::default().data(data))),
        // A lagged receiver (slow client) just skips missed messages.
        Err(_) => None,
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Full evidence artifact for a finding: the complete captured tool output,
/// with its recorded SHA-256 and a live re-hash so the UI can show the digest
/// and whether the on-disk artifact still verifies.
async fn evidence_detail(State(st): State<St>, Path(id): Path<u32>) -> impl IntoResponse {
    let locator = { st.engine.lock().unwrap().evidence_for(id) };
    let (path, sha, excerpt, title, tool, category) = match locator {
        Some(v) => v,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": "no such finding" })),
            )
                .into_response()
        }
    };
    let mut content = String::new();
    let mut verified = false;
    let mut present = false;
    if !path.trim().is_empty() {
        if let Ok(bytes) = std::fs::read(&path) {
            present = true;
            verified = !sha.is_empty() && sha256::hex(&bytes) == sha;
            // Cap the returned body; the file on disk is complete.
            let text = String::from_utf8_lossy(&bytes);
            content = text.chars().take(200_000).collect();
        }
    }
    Json(json!({
        "ok": true, "id": id, "title": title, "tool": tool, "category": category,
        "evidence_path": path, "sha256": sha, "artifact_present": present,
        "sha256_verified": verified, "excerpt": excerpt, "content": content,
    }))
    .into_response()
}

/// Draft advisory markdown for a finding (reports/finding-<id>.md).
async fn report_detail(Path(id): Path<u32>) -> impl IntoResponse {
    let path = format!("reports/finding-{id}.md");
    match std::fs::read_to_string(&path) {
        Ok(md) => Json(json!({ "ok": true, "id": id, "path": path, "markdown": md }))
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "no advisory written for this finding yet" })),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
struct LedgerQuery {
    limit: Option<usize>,
    scan: Option<String>,
}

/// Review the RAW LLM ledger. One file per scan: by default the CURRENT scan's
/// entries (default 100, `?limit=N`, `?limit=0` for all) plus a chain-integrity
/// summary (always re-walked). `?scan=<file>` reviews an earlier scan instead;
/// `scans` lists every scan file with its entry count and integrity.
async fn ledger_handler(Query(q): Query<LedgerQuery>) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(100);
    // Resolve to a real scan file (rejects unknown names / path traversal, falling
    // back to the current scan) so the reported name matches the data served.
    let resolved = ledger::resolve_name(q.scan.as_deref());
    let scan = Some(resolved.as_str());
    let entries = ledger::entries(scan, limit);
    Json(json!({
        "ok": true,
        "scan": resolved,
        "current_scan": ledger::current_scan(),
        "scans": ledger::scans(),
        "count": entries.len(),
        "verified": ledger::verify(scan),
        "entries": entries,
    }))
}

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
    // Roll the RAW LLM ledger to a fresh file for this scan (new chain from genesis).
    let scan_file = ledger::start_scan();
    // Reclaim the previous scan's in-flight container(s) so the new scan starts
    // stepping immediately instead of blocking on the old tool's full budget
    // (#85). Snapshot the ids BEFORE swapping the engine — only superseded
    // containers can be running now — then kill exactly those ids below, so a
    // container the new scan starts later (a fresh id) is never touched. The
    // drained result is discarded by the generation fence, so this reclaims
    // wall-clock only; it is cleanup of a superseded scan, not a dispatch gate.
    let superseded_containers = arsenal::inflight_container_ids();
    {
        let mut e = st.engine.lock().unwrap();
        *e = Engine::new(eng);
        e.set_llm_configured(st.llm_cfg.lock().unwrap().has_key());
        e.launch();
        e.log_external(1, true, "launch: direct tool execution".into());
    }
    tokio::spawn(arsenal::kill_container_ids(superseded_containers));
    let st2 = st.clone();
    tokio::spawn(async move {
        let (scope, src, gen) = {
            let e = st2.engine.lock().unwrap();
            (e.eng.scope_hosts.clone(), e.source_dir(), e.gen)
        };
        if let Ok(facts) = tokio::task::spawn_blocking(move || recon::run_recon(&scope, src)).await
        {
            // Apply only if this scan is still live; a relaunch (target switch)
            // supersedes this recon and its facts describe the old target. (#77)
            st2.engine.lock().unwrap().set_recon(gen, facts);
        }
    });
    Json(json!({ "ok": true, "image_present": image, "mode": "direct", "ledger_scan": scan_file }))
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
            // Same as launch: reclaim the superseded scan's in-flight
            // container(s) so the reset scan is not blocked on the old tool
            // draining. Snapshot before the swap, kill after. (#85)
            let superseded = arsenal::inflight_container_ids();
            *e = Engine::new(eng);
            e.launch();
            tokio::spawn(arsenal::kill_container_ids(superseded));
        }
        _ => {}
    }
    let brief = e.run_brief();
    let run = e.run_label();
    drop(e);
    emit(&st.events, "run.state", brief);
    Json(json!({ "ok": true, "run": run }))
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
    // The endpoint the finding should cite is the agent's target when given.
    let locus = args.target.clone().unwrap_or_else(|| host.clone());
    emit(&st.events, "tool.started", json!({ "tool": tool, "host": locus, "manual": true }));
    let output = arsenal::run_tool(&binary, &tool, &host, &args).await;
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
    emit(&st.events, "tool.finished", json!({
        "tool": tool, "host": locus, "manual": true,
        "ok": matches!(&output, Ok(o) if o.success),
    }));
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

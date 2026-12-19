use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};

use crate::ban_tracker;
use crate::{APP_VERSION, AppState};

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

const SOCKET_HINT: &str = "Mount /var/run/docker.sock and set CROWDSEC_CONTAINER. The Docker socket grants root-equivalent host access.";
const ALLOWLIST_NAME: &str = "cs_map_allow";

#[derive(Deserialize)]
pub struct IpAction {
    ip: String,
    #[serde(default)]
    duration: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoveAllowlistAction {
    list: String,
    value: String,
}

#[derive(Clone, Debug, Serialize)]
struct Bouncer {
    own: bool,
    name: String,
    #[serde(rename = "type")]
    bouncer_type: String,
    version: String,
    ip: String,
    #[serde(rename = "lastPull")]
    last_pull: String,
    #[serde(rename = "ageSeconds")]
    age_seconds: Option<i64>,
    revoked: bool,
    status: String,
}

pub async fn run_cscli(state: &AppState, args: &[&str]) -> Result<String, String> {
    if state.config.crowdsec_container.trim().is_empty() {
        return Err(format!("CROWDSEC_CONTAINER is not set. {SOCKET_HINT}"));
    }
    let docker = state
        .docker_client
        .as_ref()
        .ok_or_else(|| format!("Docker is unavailable. {SOCKET_HINT}"))?;
    let mut command = vec!["cscli"];
    command.extend(args);
    let exec = docker
        .create_exec(
            &state.config.crowdsec_container,
            CreateExecOptions {
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                cmd: Some(command),
                ..Default::default()
            },
        )
        .await
        .map_err(|error| format!("Could not create cscli exec: {error}"))?;
    let output = docker
        .start_exec(&exec.id, None)
        .await
        .map_err(|error| format!("Could not start cscli exec: {error}"))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    match output {
        StartExecResults::Attached { mut output, .. } => {
            while let Some(message) = output.next().await {
                let message =
                    message.map_err(|error| format!("Could not read cscli output: {error}"))?;
                match message {
                    LogOutput::StdOut { message } => stdout.extend_from_slice(&message),
                    LogOutput::StdErr { message } => stderr.extend_from_slice(&message),
                    _ => {}
                }
            }
        }
        StartExecResults::Detached => return Err("cscli unexpectedly started detached".into()),
    }
    let inspected = docker
        .inspect_exec(&exec.id)
        .await
        .map_err(|error| format!("Could not inspect cscli exec: {error}"))?;
    let status = inspected.exit_code.unwrap_or(-1);
    if status != 0 {
        let detail = String::from_utf8_lossy(&stderr);
        return Err(format!(
            "cscli exited with status {status}: {}",
            detail.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
}

fn valid_ip(value: &str) -> Result<String, String> {
    let value = value.trim();
    value
        .parse::<IpAddr>()
        .map(|_| value.to_string())
        .map_err(|_| "A valid IPv4 or IPv6 address is required".into())
}

fn valid_list_value(value: &str) -> Result<String, String> {
    let value = value.trim();
    let mut parts = value.split('/');
    let address = parts
        .next()
        .unwrap_or_default()
        .parse::<IpAddr>()
        .map_err(|_| "A valid IP address or CIDR range is required".to_string())?;
    if let Some(prefix) = parts.next() {
        let max = if address.is_ipv4() { 32 } else { 128 };
        if parts.next().is_some()
            || prefix
                .parse::<u8>()
                .ok()
                .is_none_or(|value| value as u32 > max)
        {
            return Err("A valid IP address or CIDR range is required".into());
        }
    }
    Ok(value.to_string())
}

fn valid_list_name(value: &str) -> Result<String, String> {
    let value = value.trim();
    if !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    {
        Ok(value.to_string())
    } else {
        Err("A valid allowlist name is required".into())
    }
}

fn action_error(error: String) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error })))
}

fn actions_available(state: &AppState) -> Result<(), String> {
    if state.demo_mode {
        return Err("Actions are disabled in demo mode".into());
    }
    if !state.config.actions_enabled {
        return Err("Actions are disabled. Set ACTIONS_ENABLED=true behind authentication or a trusted reverse proxy.".into());
    }
    Ok(())
}

pub async fn api_bouncers(State(state): State<AppState>) -> ApiResult {
    let generated_at = Utc::now();
    if state.demo_mode {
        return Ok(Json(json!({
            "generatedAt": generated_at.to_rfc3339(),
            "staleMinutes": state.config.bouncer_stale_minutes,
            "bouncers": [],
            "available": false,
            "problems": 0,
            "warning": "Not available in demo mode"
        })));
    }
    let payload = match run_cscli(&state, &["bouncers", "list", "-o", "json"]).await {
        Ok(output) => match serde_json::from_str::<Value>(&output) {
            Ok(payload) => payload,
            Err(error) => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": format!("cscli returned invalid JSON: {error}") })),
                ));
            }
        },
        Err(error) => {
            return Ok(Json(json!({
                "generatedAt": generated_at.to_rfc3339(),
                "staleMinutes": state.config.bouncer_stale_minutes,
                "bouncers": [],
                "available": false,
                "problems": 0,
                "warning": error
            })));
        }
    };
    let bouncers = normalize_bouncers(&payload, state.config.bouncer_stale_minutes, generated_at);
    let problems = bouncers
        .iter()
        .filter(|item| matches!(item.status.as_str(), "stale" | "never" | "revoked"))
        .count();
    Ok(Json(json!({
        "generatedAt": generated_at.to_rfc3339(),
        "staleMinutes": state.config.bouncer_stale_minutes,
        "bouncers": bouncers,
        "available": true,
        "problems": problems
    })))
}

fn normalize_bouncers(payload: &Value, stale_minutes: u64, now: DateTime<Utc>) -> Vec<Bouncer> {
    let mut items = payload
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?.to_string();
            let raw_pull = item
                .get("last_pull")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let last_pull = (!raw_pull.starts_with("0001"))
                .then(|| DateTime::parse_from_rfc3339(raw_pull).ok())
                .flatten();
            let age_seconds =
                last_pull.map(|time| (now - time.with_timezone(&Utc)).num_seconds().max(0));
            let revoked = item
                .get("revoked")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || item.get("valid").and_then(Value::as_bool) == Some(false);
            let own = name == "crowdsec-map" || name.starts_with("crowdsec-map@");
            let status = if revoked {
                "revoked"
            } else if age_seconds.is_none() {
                "never"
            } else if stale_minutes > 0
                && age_seconds.is_some_and(|age| age > (stale_minutes * 60) as i64)
            {
                "stale"
            } else {
                "ok"
            };
            let status = if own && matches!(status, "stale" | "never") {
                "idle"
            } else {
                status
            };
            Some(Bouncer {
                own,
                name,
                bouncer_type: item
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                version: item
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                ip: item
                    .get("ip_address")
                    .or_else(|| item.get("ip"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                last_pull: last_pull
                    .map(|time| time.with_timezone(&Utc).to_rfc3339())
                    .unwrap_or_default(),
                age_seconds,
                revoked,
                status: status.into(),
            })
        })
        .collect::<Vec<_>>();
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items
}

pub async fn cleanup_own_bouncers(state: &AppState) -> Result<(), String> {
    if !state.config.bouncer_cleanup
        || state.demo_mode
        || state.config.crowdsec_container.is_empty()
        || state.config.lapi_api_key.is_empty()
    {
        return Ok(());
    }
    let output = run_cscli(state, &["bouncers", "list", "-o", "json"]).await?;
    let payload: Value =
        serde_json::from_str(&output).map_err(|error| format!("invalid bouncer JSON: {error}"))?;
    let items = payload.as_array().cloned().unwrap_or_default();
    let key_hash = format!("{:x}", Sha256::digest(state.config.lapi_api_key.as_bytes()));
    let own_name = items
        .iter()
        .find(|item| {
            item.get("api_key")
                .and_then(Value::as_str)
                .is_some_and(|hash| hash.eq_ignore_ascii_case(&key_hash))
        })
        .and_then(|item| item.get("name").and_then(Value::as_str))
        .map(ToOwned::to_owned);
    let Some(own_name) = own_name else {
        return Ok(());
    };
    let minimum_age = state.config.bouncer_stale_minutes.max(10) as i64 * 60;
    let now = Utc::now();
    for item in items {
        let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
        if name == own_name
            || !name.starts_with("crowdsec-map@")
            || item
                .get("revoked")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            continue;
        }
        let stale = item
            .get("last_pull")
            .and_then(Value::as_str)
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|time| (now - time.with_timezone(&Utc)).num_seconds() > minimum_age)
            .unwrap_or(true);
        if stale {
            run_cscli(state, &["bouncers", "delete", name]).await?;
            crate::info!(bouncer = %name, "removed stale crowdsec-map bouncer");
        }
    }
    Ok(())
}

pub async fn api_allowlists(State(state): State<AppState>) -> ApiResult {
    let generated_at = Utc::now().to_rfc3339();
    if state.demo_mode {
        return Ok(Json(json!({
            "generatedAt": generated_at,
            "lists": [],
            "total": 0,
            "available": false,
            "warning": "Not available in demo mode",
            "actionsEnabled": false
        })));
    }
    let output = match run_cscli(&state, &["allowlists", "list", "-o", "json"]).await {
        Ok(output) => output,
        Err(error) => {
            return Ok(Json(json!({
                "generatedAt": generated_at,
                "lists": [],
                "total": 0,
                "available": false,
                "warning": error,
                "actionsEnabled": state.config.actions_enabled
            })));
        }
    };
    let listed: Value = serde_json::from_str(&output).map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("cscli returned invalid allowlist JSON: {error}") })),
        )
    })?;
    let names = listed
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("name").and_then(Value::as_str))
        .collect::<Vec<_>>();
    let mut lists = Vec::new();
    for name in names {
        match run_cscli(&state, &["allowlists", "inspect", name, "-o", "json"]).await {
            Ok(inspect) => match serde_json::from_str::<Value>(&inspect) {
                Ok(payload) => lists.push(normalize_allowlist(name, &payload)),
                Err(error) => lists.push(json!({
                    "name": name,
                    "description": "",
                    "items": [],
                    "error": format!("Invalid cscli JSON: {error}")
                })),
            },
            Err(error) => lists.push(json!({
                "name": name,
                "description": "",
                "items": [],
                "error": error
            })),
        }
    }
    lists.sort_by(|left, right| {
        left["name"]
            .as_str()
            .unwrap_or_default()
            .cmp(right["name"].as_str().unwrap_or_default())
    });
    let total = lists
        .iter()
        .map(|list| list["items"].as_array().map_or(0, Vec::len))
        .sum::<usize>();
    Ok(Json(json!({
        "generatedAt": generated_at,
        "lists": lists,
        "total": total,
        "available": true,
        "actionsEnabled": state.config.actions_enabled
    })))
}

fn normalize_allowlist(name: &str, payload: &Value) -> Value {
    let items = payload
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let value = item
                .get("value")
                .or_else(|| item.get("ip"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            (!value.is_empty()).then(|| json!({
                "value": value,
                "description": item.get("description").and_then(Value::as_str).unwrap_or_default(),
                "createdAt": item.get("created_at").or_else(|| item.get("createdAt")).and_then(Value::as_str).unwrap_or_default(),
                "expiration": item.get("expiration").or_else(|| item.get("expires_at")).and_then(Value::as_str).unwrap_or_default()
            }))
        })
        .collect::<Vec<_>>();
    json!({
        "name": payload.get("name").and_then(Value::as_str).unwrap_or(name),
        "description": payload.get("description").and_then(Value::as_str).unwrap_or_default(),
        "items": items
    })
}

pub async fn api_delete_decision(
    State(state): State<AppState>,
    Json(payload): Json<IpAction>,
) -> ApiResult {
    actions_available(&state).map_err(action_error)?;
    let ip = valid_ip(&payload.ip).map_err(action_error)?;
    delete_decision(&state, &ip).await.map_err(action_error)?;
    Ok(Json(json!({ "ip": ip, "method": "cscli", "message": "" })))
}

async fn delete_decision(state: &AppState, ip: &str) -> Result<(), String> {
    if !state.config.crowdsec_container.is_empty() && state.docker_client.is_some() {
        if let Err(error) = run_cscli(state, &["decisions", "delete", "--ip", ip]).await {
            crate::warn!(error = %error, ip, "cscli decision deletion failed; trying LAPI");
        } else {
            state.active_bans_cache.lock().await.take();
            ban_tracker::mark_deleted(ip).await;
            return Ok(());
        }
    }
    let token = crate::crowdsec_api::lapi_token(state)
        .await
        .ok_or_else(|| {
            "Decision deletion needs Docker/cscli or LAPI watcher credentials".to_string()
        })?;
    let response = state
        .client
        .delete(format!(
            "{}/v1/decisions?ip={ip}",
            state.config.lapi_url.trim_end_matches('/')
        ))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|error| format!("LAPI delete failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "LAPI delete failed with HTTP {}",
            response.status()
        ));
    }
    state.active_bans_cache.lock().await.take();
    ban_tracker::mark_deleted(ip).await;
    Ok(())
}

pub async fn api_allowlist(
    State(state): State<AppState>,
    Json(payload): Json<IpAction>,
) -> ApiResult {
    actions_available(&state).map_err(action_error)?;
    let ip = valid_ip(&payload.ip).map_err(action_error)?;
    let duration = payload.duration.as_deref().unwrap_or("permanent");
    let expiration = match duration {
        "" | "permanent" => None,
        "15m" | "1h" | "24h" => Some(duration),
        _ => {
            return Err(action_error(
                "Duration must be permanent, 15m, 1h or 24h".into(),
            ));
        }
    };
    let create = run_cscli(
        &state,
        &[
            "allowlists",
            "create",
            ALLOWLIST_NAME,
            "-d",
            "IPs allowed from CrowdSec Map",
        ],
    )
    .await;
    if let Err(error) = create
        && !error.to_lowercase().contains("already exist")
    {
        return Err(action_error(error));
    }
    let mut add_args = vec![
        "allowlists",
        "add",
        ALLOWLIST_NAME,
        &ip,
        "-d",
        "Added from CrowdSec Map",
    ];
    if let Some(expiration) = expiration {
        add_args.extend(["--expiration", expiration]);
    }
    if let Err(error) = run_cscli(&state, &add_args).await {
        if !error.to_lowercase().contains("already") && !error.to_lowercase().contains("exist") {
            return Err(action_error(error));
        }
        run_cscli(&state, &["allowlists", "remove", ALLOWLIST_NAME, &ip])
            .await
            .map_err(action_error)?;
        run_cscli(&state, &add_args).await.map_err(action_error)?;
    }
    delete_decision(&state, &ip).await.map_err(action_error)?;
    Ok(Json(json!({
        "ip": ip,
        "allowlist": ALLOWLIST_NAME,
        "expiration": expiration.unwrap_or_default(),
        "decisionsMessage": ""
    })))
}

pub async fn api_remove_allowlist(
    State(state): State<AppState>,
    Json(payload): Json<RemoveAllowlistAction>,
) -> ApiResult {
    actions_available(&state).map_err(action_error)?;
    let list = valid_list_name(&payload.list).map_err(action_error)?;
    let value = valid_list_value(&payload.value).map_err(action_error)?;
    let output = run_cscli(&state, &["allowlists", "remove", &list, &value])
        .await
        .map_err(action_error)?;
    Ok(Json(json!({
        "allowlist": list,
        "value": value,
        "message": output
    })))
}

pub async fn api_diagnostics(State(state): State<AppState>) -> ApiResult {
    let started = Instant::now();
    let mut checks = Vec::new();
    checks.push(json!({
        "id": "runtime",
        "label": "Version and runtime",
        "status": "info",
        "detail": format!("{APP_VERSION}, Rust {}, {}", env!("CARGO_PKG_VERSION"), if state.demo_mode { "demo mode" } else { "live mode" })
    }));
    checks.push(check_lapi(&state).await);
    checks.push(check_docker(&state).await);
    checks.push(check_bouncers(&state).await);
    checks.push(check_logs(&state).await);
    checks.push(check_data(&state).await);
    let action_auth = (!state.config.auth_user.is_empty()
        && !state.config.auth_password.is_empty())
        || !state.config.auth_token.is_empty();
    checks.push(json!({
        "id": "auth",
        "label": "Actions",
        "status": if state.config.actions_enabled && !state.demo_mode {
            if action_auth { "ok" } else { "warn" }
        } else {
            "info"
        },
        "detail": if state.config.actions_enabled {
            if action_auth {
                "Actions are enabled and authentication is configured."
            } else {
                "Actions are enabled without built-in login. Protect CrowdSec Map with a trusted reverse proxy."
            }
        } else {
            "Actions are disabled; the dashboard is read-only."
        }
    }));
    let summary = ["ok", "warn", "fail", "info"]
        .into_iter()
        .map(|status| {
            (
                status,
                checks
                    .iter()
                    .filter(|check| check["status"].as_str() == Some(status))
                    .count(),
            )
        })
        .collect::<HashMap<_, _>>();
    crate::debug!(
        elapsed_ms = started.elapsed().as_millis(),
        "diagnostics completed"
    );
    Ok(Json(json!({
        "generatedAt": Utc::now().to_rfc3339(),
        "version": APP_VERSION,
        "summary": summary,
        "checks": checks
    })))
}

async fn check_lapi(state: &AppState) -> Value {
    if state.demo_mode {
        return json!({ "id": "lapi", "label": "CrowdSec LAPI reachable", "status": "info", "detail": "Demo mode." });
    }
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        state
            .client
            .get(format!("{}/health", state.config.lapi_url))
            .send(),
    )
    .await;
    match result {
        Ok(Ok(response)) => json!({
            "id": "lapi",
            "label": "CrowdSec LAPI reachable",
            "status": "ok",
            "detail": format!("LAPI answered HTTP {}.", response.status())
        }),
        Ok(Err(error)) => json!({
            "id": "lapi",
            "label": "CrowdSec LAPI reachable",
            "status": "fail",
            "detail": format!("LAPI is not reachable: {error}")
        }),
        Err(_) => json!({
            "id": "lapi",
            "label": "CrowdSec LAPI reachable",
            "status": "fail",
            "detail": "LAPI did not answer within 8 seconds."
        }),
    }
}

async fn check_docker(state: &AppState) -> Value {
    if state.config.crowdsec_container.is_empty() {
        return json!({
            "id": "docker",
            "label": "Docker socket and CrowdSec container",
            "status": "info",
            "detail": "CROWDSEC_CONTAINER is not set; only LAPI-backed features are available."
        });
    }
    let Some(docker) = state.docker_client.as_ref() else {
        return json!({
            "id": "docker",
            "label": "Docker socket and CrowdSec container",
            "status": "fail",
            "detail": "Docker socket is unavailable."
        });
    };
    match docker
        .inspect_container(&state.config.crowdsec_container, None)
        .await
    {
        Ok(container) => {
            let running = container
                .state
                .and_then(|state| state.running)
                .unwrap_or(false);
            json!({
                "id": "docker",
                "label": "Docker socket and CrowdSec container",
                "status": if running { "ok" } else { "warn" },
                "detail": format!("Container \"{}\" {}.", state.config.crowdsec_container, if running { "is running" } else { "is not running" })
            })
        }
        Err(error) => json!({
            "id": "docker",
            "label": "Docker socket and CrowdSec container",
            "status": "fail",
            "detail": format!("Container could not be inspected: {error}")
        }),
    }
}

async fn check_bouncers(state: &AppState) -> Value {
    if state.demo_mode || state.config.crowdsec_container.is_empty() {
        return json!({
            "id": "bouncers",
            "label": "Bouncers pulling decisions",
            "status": "info",
            "detail": "Bouncer status is unavailable without CROWDSEC_CONTAINER."
        });
    }
    let output = run_cscli(state, &["bouncers", "list", "-o", "json"]).await;
    match output {
        Ok(output) => match serde_json::from_str::<Value>(&output) {
            Ok(payload) => {
                let items =
                    normalize_bouncers(&payload, state.config.bouncer_stale_minutes, Utc::now());
                let real = items.iter().filter(|item| !item.own).collect::<Vec<_>>();
                let problems = real
                    .iter()
                    .filter(|item| matches!(item.status.as_str(), "stale" | "never" | "revoked"))
                    .count();
                json!({
                    "id": "bouncers",
                    "label": "Bouncers pulling decisions",
                    "status": if real.is_empty() || problems > 0 { "warn" } else { "ok" },
                    "detail": if real.is_empty() {
                        "No enforcement bouncer is registered.".to_string()
                    } else if problems > 0 {
                        format!("{problems} of {} bouncers are not pulling decisions.", real.len())
                    } else {
                        format!("{} bouncer(s) are pulling decisions.", real.len())
                    }
                })
            }
            Err(error) => json!({
                "id": "bouncers",
                "label": "Bouncers pulling decisions",
                "status": "fail",
                "detail": format!("cscli returned invalid JSON: {error}")
            }),
        },
        Err(error) => json!({
            "id": "bouncers",
            "label": "Bouncers pulling decisions",
            "status": "fail",
            "detail": error
        }),
    }
}

async fn check_logs(state: &AppState) -> Value {
    let paths = state
        .config
        .investigation_log_paths
        .iter()
        .filter(|pattern| {
            glob::glob(pattern)
                .ok()
                .is_some_and(|mut matches| matches.any(|item| item.is_ok()))
        })
        .count();
    json!({
        "id": "logs",
        "label": "Log files (Investigation)",
        "status": if paths > 0 { "ok" } else { "warn" },
        "detail": if paths > 0 {
            format!("{paths} configured log pattern(s) have readable matches.")
        } else {
            "No configured investigation log files were found.".to_string()
        }
    })
}

async fn check_data(state: &AppState) -> Value {
    let folders = [
        state.config.history_database_file.as_str(),
        state.config.ban_tracker_file.as_str(),
    ]
    .into_iter()
    .filter_map(|file| Path::new(file).parent())
    .map(ToOwned::to_owned)
    .collect::<HashSet<_>>();
    let mut failures = Vec::new();
    for folder in folders {
        let probe = folder.join(".crowdsec-map-write-probe");
        if let Err(error) = tokio::fs::create_dir_all(&folder).await {
            failures.push(format!("{}: {error}", folder.display()));
            continue;
        }
        if let Err(error) = tokio::fs::write(&probe, b"ok").await {
            failures.push(format!("{}: {error}", folder.display()));
        } else {
            let _ = tokio::fs::remove_file(&probe).await;
        }
    }
    json!({
        "id": "data",
        "label": "Data folder writable",
        "status": if failures.is_empty() { "ok" } else { "fail" },
        "detail": if failures.is_empty() {
            "History and ban-tracker folders are writable.".to_string()
        } else {
            format!("Not writable: {}", failures.join("; "))
        }
    })
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use serde_json::json;

    use super::normalize_bouncers;

    #[test]
    fn flags_stale_bouncers_but_not_own_on_demand_entries() {
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:20:00Z").unwrap();
        let bouncers = normalize_bouncers(
            &json!([
                {
                    "name": "firewall",
                    "type": "crowdsec-firewall-bouncer",
                    "last_pull": "2026-01-01T00:00:00Z"
                },
                {
                    "name": "crowdsec-map@172.18.0.3",
                    "last_pull": "0001-01-01T00:00:00Z"
                }
            ]),
            10,
            now.with_timezone(&chrono::Utc),
        );
        assert_eq!(bouncers[0].name, "crowdsec-map@172.18.0.3");
        assert_eq!(bouncers[0].status, "idle");
        assert_eq!(bouncers[1].name, "firewall");
        assert_eq!(bouncers[1].status, "stale");
    }

    #[test]
    fn disabling_stale_threshold_keeps_recently_seen_bouncers_ok() {
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:20:00Z").unwrap();
        let bouncers = normalize_bouncers(
            &json!([{ "name": "firewall", "last_pull": "2026-01-01T00:00:00Z" }]),
            0,
            now.with_timezone(&chrono::Utc),
        );
        assert_eq!(bouncers[0].status, "ok");
    }
}

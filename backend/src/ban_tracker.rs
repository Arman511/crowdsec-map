use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::AppState;
use crate::models::models::ActiveBan;

const EXPIRY_TOLERANCE_MS: i64 = 90_000;
const RETENTION_MS: i64 = 30 * 86_400_000;
const MAX_ENDED: usize = 2_000;
const APP_DELETE_MEMORY_MS: i64 = 10 * 60_000;

static DELETED_BY_APP: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Tracker {
    #[serde(default)]
    active: BTreeMap<String, ActiveState>,
    #[serde(default)]
    ended: BTreeMap<String, EndedState>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ActiveState {
    #[serde(rename = "expiresAt")]
    expires_at: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct EndedState {
    status: String,
    at: i64,
}

fn deleted_by_app() -> &'static Mutex<HashMap<String, i64>> {
    DELETED_BY_APP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub async fn mark_deleted(ip: &str) {
    deleted_by_app()
        .lock()
        .await
        .insert(ip.to_string(), Utc::now().timestamp_millis());
}

pub async fn track_bans(state: &AppState, active_bans: &[ActiveBan]) -> HashMap<String, String> {
    let now = Utc::now().timestamp_millis();
    let mut tracker = read_tracker(&state.config.ban_tracker_file).await;
    let mut remembered_deletions = deleted_by_app().lock().await;
    remembered_deletions.retain(|_, at| now - *at < APP_DELETE_MEMORY_MS);

    let deleted: HashSet<String> = remembered_deletions.keys().cloned().collect();
    let current: HashSet<String> = active_bans
        .iter()
        .filter_map(|ban| nonempty_ip(ban))
        .collect();

    for ban in active_bans {
        let Some(ip) = nonempty_ip(ban) else {
            continue;
        };
        tracker.ended.remove(&ip);
        let expires_at = parse_remaining_ms(&ban.duration).map(|remaining| now + remaining);
        tracker.active.insert(ip, ActiveState { expires_at });
    }

    let disappeared: Vec<String> = tracker
        .active
        .keys()
        .filter(|ip| !current.contains(*ip))
        .cloned()
        .collect();
    for ip in disappeared {
        let Some(previous) = tracker.active.remove(&ip) else {
            continue;
        };
        let expired = previous
            .expires_at
            .is_some_and(|expires_at| now >= expires_at - EXPIRY_TOLERANCE_MS);
        let status = if deleted.contains(&ip) {
            "deleted"
        } else if expired {
            "expired"
        } else {
            "ended"
        };
        tracker.ended.insert(
            ip.clone(),
            EndedState {
                status: status.into(),
                at: now,
            },
        );
        remembered_deletions.remove(&ip);
    }

    let mut ended = tracker.ended.into_iter().collect::<Vec<_>>();
    ended.retain(|(_, info)| now - info.at < RETENTION_MS);
    ended.sort_by_key(|(_, info)| std::cmp::Reverse(info.at));
    ended.truncate(MAX_ENDED);
    tracker.ended = ended.into_iter().collect();

    if let Err(error) = write_tracker(&state.config.ban_tracker_file, &tracker).await {
        crate::warn!(error = %error, "could not save ban tracker");
    }

    tracker
        .ended
        .into_iter()
        .map(|(ip, info)| (ip, info.status))
        .collect()
}

pub async fn known_ended(state: &AppState) -> HashMap<String, String> {
    let now = Utc::now().timestamp_millis();
    read_tracker(&state.config.ban_tracker_file)
        .await
        .ended
        .into_iter()
        .filter(|(_, info)| now - info.at < RETENTION_MS)
        .map(|(ip, info)| (ip, info.status))
        .collect()
}

fn nonempty_ip(ban: &ActiveBan) -> Option<String> {
    let ip = if ban.ip.trim().is_empty() {
        &ban.value
    } else {
        &ban.ip
    };
    (!ip.trim().is_empty()).then(|| ip.trim().to_string())
}

pub fn parse_remaining_ms(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    let mut total = 0_f64;
    let mut index = 0;
    let mut matched = false;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() && bytes[index] != b'.' {
            index += 1;
            continue;
        }
        let start = index;
        let mut dots = 0;
        while index < bytes.len()
            && (bytes[index].is_ascii_digit() || (bytes[index] == b'.' && dots == 0))
        {
            if bytes[index] == b'.' {
                dots += 1;
            }
            index += 1;
        }
        let number = value[start..index].parse::<f64>().ok()?;
        let Some(unit) = bytes.get(index).copied() else {
            break;
        };
        let multiplier = match unit {
            b'd' => 86_400_000_f64,
            b'h' => 3_600_000_f64,
            b'm' => 60_000_f64,
            b's' => 1_000_f64,
            _ => {
                continue;
            }
        };
        total += number * multiplier;
        matched = true;
        index += 1;
    }
    matched.then(|| total as i64)
}

async fn read_tracker(file: &str) -> Tracker {
    match tokio::fs::read(file).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => Tracker::default(),
    }
}

async fn write_tracker(file: &str, tracker: &Tracker) -> Result<(), String> {
    if let Some(parent) = Path::new(file).parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|error| error.to_string())?;
    }
    let temporary = format!("{file}.tmp");
    let bytes = serde_json::to_vec(tracker).map_err(|error| error.to_string())?;
    tokio::fs::write(&temporary, bytes)
        .await
        .map_err(|error| error.to_string())?;
    tokio::fs::rename(&temporary, file)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::parse_remaining_ms;

    #[test]
    fn parses_compound_remaining_duration() {
        assert_eq!(parse_remaining_ms("1h 15m 2s"), Some(4_502_000));
    }

    #[test]
    fn rejects_unparseable_duration() {
        assert_eq!(parse_remaining_ms("permanent"), None);
    }
}

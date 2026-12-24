//! In-process admin client.
//!
//! Both the `arcticwolfctl` binary and the integration tests drive the
//! admin protocol through these functions, so the wire round trip is
//! exercised without forking a separate process. The functions speak the
//! Phase 1 length-prefixed JSON codec ([`super::protocol`]).

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::UnixStream;

use super::protocol::framed;
use super::request::AdminRequest;
use super::response::AdminResponse;
use crate::config::ExportConfig;
use crate::fsal::multi_export::ExportSelector;

/// Connect to the admin socket, send one request, and return the decoded
/// response. The connection is closed when the returned value is produced.
pub async fn send_request(socket_path: &Path, request: &AdminRequest) -> Result<AdminResponse> {
    let stream = UnixStream::connect(socket_path).await.with_context(|| {
        format!(
            "failed to connect to admin socket {}",
            socket_path.display()
        )
    })?;
    let mut connection = framed(stream);

    let payload = serde_json::to_vec(request).context("serializing admin request")?;
    connection
        .send(Bytes::from(payload))
        .await
        .context("sending admin request")?;

    let frame = connection
        .next()
        .await
        .ok_or_else(|| anyhow!("admin connection closed before a response was received"))?
        .context("reading admin response frame")?;
    serde_json::from_slice(&frame).context("decoding admin response")
}

/// Send `request` and unwrap the success payload, turning an
/// `AdminResponse::Err` into an `anyhow` error.
async fn fetch(socket_path: &Path, request: &AdminRequest) -> Result<Value> {
    match send_request(socket_path, request).await? {
        AdminResponse::Ok { data } => Ok(data),
        AdminResponse::Err { error } => bail!("admin error: {error}"),
    }
}

/// Fetch the daemon `status` payload.
pub async fn fetch_status(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::Status).await
}

/// Fetch the daemon `version` payload.
pub async fn fetch_version(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::Version).await
}

/// Fetch the tracing filter directive currently in effect (`log-level get`).
pub async fn fetch_log_level(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::LogLevelGet).await
}

/// Swap the daemon's live tracing filter (`log-level set <level>`).
///
/// The daemon rejects an unrecognized level with an `AdminResponse::Err`,
/// which surfaces here as an `anyhow` error.
pub async fn set_log_level(socket_path: &Path, level: &str) -> Result<Value> {
    fetch(
        socket_path,
        &AdminRequest::LogLevelSet {
            level: level.to_string(),
        },
    )
    .await
}

/// Fetch the live `exports list` payload (active exports + retired uids).
pub async fn fetch_exports_list(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::ExportsList).await
}

/// `exports add` — install (or pre-flight) a new export.
pub async fn exports_add(socket_path: &Path, config: ExportConfig, dry_run: bool) -> Result<Value> {
    fetch(socket_path, &AdminRequest::ExportsAdd { config, dry_run }).await
}

/// `exports remove` — retire (or pre-flight) an export.
pub async fn exports_remove(
    socket_path: &Path,
    selector: ExportSelector,
    dry_run: bool,
) -> Result<Value> {
    fetch(
        socket_path,
        &AdminRequest::ExportsRemove { selector, dry_run },
    )
    .await
}

/// `exports update` — mutate (or pre-flight) an export's `read_only`.
pub async fn exports_update(
    socket_path: &Path,
    selector: ExportSelector,
    change: crate::fsal::multi_export::ExportChange,
    dry_run: bool,
) -> Result<Value> {
    fetch(
        socket_path,
        &AdminRequest::ExportsUpdate {
            selector,
            change,
            dry_run,
        },
    )
    .await
}

/// Fetch the daemon's startup `config show` payload.
pub async fn fetch_config_show(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::ConfigShow).await
}

/// Fetch the `locks list` payload: every lock held and waited for.
pub async fn fetch_locks_list(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::LocksList).await
}

/// `locks clear` — free (or pre-flight) everything one client has.
pub async fn locks_clear(socket_path: &Path, client: &str, dry_run: bool) -> Result<Value> {
    let client = client.to_string();
    fetch(socket_path, &AdminRequest::LocksClear { client, dry_run }).await
}

/// Fetch the daemon's operational `metrics` snapshot.
pub async fn fetch_metrics(socket_path: &Path) -> Result<Value> {
    fetch(socket_path, &AdminRequest::Metrics).await
}

/// Render a `status` payload either as pretty JSON or a human summary.
pub fn render_status(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    let mut out = String::new();
    writeln!(out, "Daemon version: {}", field(data, "daemon_version"))?;
    writeln!(out, "Uptime:         {}s", field(data, "uptime_seconds"))?;
    writeln!(out, "Bind address:   {}", field(data, "bind_address"))?;
    writeln!(out, "NFS port:       {}", field(data, "nfs_port"))?;
    writeln!(out, "Mount port:     {}", field(data, "mount_port"))?;
    writeln!(out, "Portmap port:   {}", field(data, "portmap_port"))?;
    writeln!(out, "Log level:      {}", field(data, "log_level"))?;
    let frozen_for = data.get("locks_frozen_seconds").and_then(Value::as_u64);
    match frozen_for {
        None => writeln!(out, "Locks:          {}", field(data, "locks"))?,
        Some(seconds) => writeln!(
            out,
            "Locks:          frozen for {seconds}s: none is granted, those held stay"
        )?,
    }
    write!(out, "Exports:        {}", field(data, "export_count"))?;
    Ok(out)
}

/// Render a daemon `version` payload either as pretty JSON or a human
/// summary.
pub fn render_version(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    let mut out = String::new();
    writeln!(out, "Daemon version: {}", field(data, "daemon_version"))?;
    writeln!(out, "Build commit:   {}", field(data, "build_commit"))?;
    writeln!(out, "Rustc version:  {}", field(data, "rustc_version"))?;
    write!(out, "Build profile:  {}", field(data, "build_profile"))?;
    Ok(out)
}

/// Render a `log-level get` payload either as pretty JSON or a human
/// summary.
pub fn render_log_level_get(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    Ok(format!("Current log level: {}", field(data, "level")))
}

/// Render a `log-level set` payload either as pretty JSON or a human
/// summary.
pub fn render_log_level_set(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    Ok(format!("Log level set to {}", field(data, "level")))
}

/// Render an `exports list` payload.
///
/// `--json` dumps the daemon response verbatim (including `retired_uids`).
/// The default human form prints a column-aligned table of the active
/// exports only; retired uids are deliberately not shown because they're
/// rarely useful at a glance — `--json` covers the diagnostic case.
pub fn render_exports_list(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    let exports = data
        .get("exports")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("exports list response missing `exports` array"))?;

    // Column widths: header sets the floor, contents widen as needed.
    let mut uid_w = "UID".len();
    let mut name_w = "NAME".len();
    let mut fsal_w = "FSAL".len();
    for e in exports {
        uid_w = uid_w.max(e["uid"].to_string().len());
        name_w = name_w.max(
            e["name"]
                .as_str()
                .map(|s| s.len())
                .unwrap_or_else(|| e["name"].to_string().len()),
        );
        fsal_w = fsal_w.max(
            e["fsal"]
                .as_str()
                .map(|s| s.len())
                .unwrap_or_else(|| e["fsal"].to_string().len()),
        );
    }

    let mut out = String::new();
    writeln!(
        out,
        "{:<uid_w$}  {:<name_w$}  {:<fsal_w$}  READ-ONLY  SQUASH",
        "UID",
        "NAME",
        "FSAL",
        uid_w = uid_w,
        name_w = name_w,
        fsal_w = fsal_w,
    )?;
    for (idx, e) in exports.iter().enumerate() {
        let uid = e["uid"].to_string();
        let name = e["name"].as_str().unwrap_or("?");
        let fsal = e["fsal"].as_str().unwrap_or("?");
        let ro = if e["read_only"].as_bool().unwrap_or(false) {
            "true"
        } else {
            "false"
        };
        // `root`/`all`/`none`; older daemons without the field show `?`.
        let squash = e["squash"].as_str().unwrap_or("?");
        // READ-ONLY is padded to its 9-char header so SQUASH lines up.
        let line = format!(
            "{:<uid_w$}  {:<name_w$}  {:<fsal_w$}  {:<9}  {}",
            uid,
            name,
            fsal,
            ro,
            squash,
            uid_w = uid_w,
            name_w = name_w,
            fsal_w = fsal_w,
        );
        if idx + 1 == exports.len() {
            write!(out, "{}", line)?;
        } else {
            writeln!(out, "{}", line)?;
        }
    }
    Ok(out)
}

/// Render an `exports add` payload.
///
/// `--json` dumps the daemon response verbatim. The default form prints
/// `Added export <name> (uid <uid>)` on success, or — for `--dry-run` —
/// `Dry-run: would add export <name> (uid <uid>)`, symmetric with
/// `would remove` / `would update`.
pub fn render_exports_add(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    if data["dry_run"].as_bool().unwrap_or(false) {
        let would = &data["would_add"];
        return Ok(format!(
            "Dry-run: would add export {} (uid {})",
            field(would, "name"),
            field(would, "uid"),
        ));
    }
    Ok(format!(
        "Added export {} (uid {})",
        field(data, "name"),
        field(data, "uid")
    ))
}

/// Render an `exports remove` payload.
pub fn render_exports_remove(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    if data["dry_run"].as_bool().unwrap_or(false) {
        let would = &data["would_remove"];
        return Ok(format!(
            "Dry-run: would remove export {} (uid {})",
            field(would, "name"),
            field(would, "uid"),
        ));
    }
    Ok(format!(
        "Removed export {} (uid {}) — uid retired until daemon restart",
        field(data, "name"),
        field(data, "uid"),
    ))
}

/// Render an `exports update` payload.
pub fn render_exports_update(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    if data["dry_run"].as_bool().unwrap_or(false) {
        let would = &data["would_update"];
        return Ok(format!(
            "Dry-run: would update export {} (uid {}): read_only = {} -> {}, clients = {} -> {}, \
             insecure_ports = {} -> {}",
            field(would, "name"),
            field(would, "uid"),
            field(&would["from"], "read_only"),
            field(&would["to"], "read_only"),
            field(&would["from"], "clients"),
            field(&would["to"], "clients"),
            field(&would["from"], "insecure_ports"),
            field(&would["to"], "insecure_ports"),
        ));
    }
    Ok(format!(
        "Updated export {} (uid {}): read_only = {}, clients = {}, insecure_ports = {}",
        field(data, "name"),
        field(data, "uid"),
        field(data, "read_only"),
        field(data, "clients"),
        field(data, "insecure_ports"),
    ))
}

/// Render a `config show` payload.
///
/// Pretty-prints the config as JSON regardless of `json` — the human form
/// IS the JSON form for v1 (per the issue plan, sensitive-field redaction
/// and a human-curated layout land later). The `--json` flag is accepted
/// to keep the flag surface consistent across commands.
pub fn render_config_show(data: &Value, _json: bool) -> Result<String> {
    Ok(serde_json::to_string_pretty(data)?)
}

/// Render a `locks list` payload.
///
/// The human form is a table of one line for each lock and waiter; under
/// it, what the table leaves out, if anything.
pub fn render_locks_list(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    if data["enabled"] == false {
        return Ok(
            "Locks are off: the server has no [server] state_dir or state_secret".to_string(),
        );
    }
    let clients = data["clients"]
        .as_array()
        .ok_or_else(|| anyhow!("locks list response missing `clients` array"))?;
    let header = [
        "CLIENT", "PROTOCOL", "EXPORT", "INODE", "BYTES", "MODE", "SVID", "STATE",
    ];
    let mut rows = vec![header.map(str::to_string)];
    let mut notes = Vec::new();
    for client in clients {
        let locks = client["locks"].as_array().map_or(&[][..], Vec::as_slice);
        for lock in locks {
            let export = match &lock["export"] {
                Value::String(name) => name.clone(),
                _ => format!("(removed, uid {})", field(lock, "export_uid")),
            };
            let end = match &lock["end"] {
                Value::Null => "end".to_string(),
                last => last.to_string(),
            };
            rows.push([
                field(client, "client"),
                field(client, "protocol"),
                export,
                field(lock, "inode"),
                format!("{}-{end}", field(lock, "start")),
                field(lock, "mode"),
                field(lock, "svid"),
                field(lock, "state"),
            ]);
        }
        let count = |key: &str| client[key].as_u64().unwrap_or(0);
        let has = count("held") + count("waiting");
        let left_out = has.saturating_sub(u64::try_from(locks.len())?);
        if left_out > 0 {
            notes.push(format!(
                "Not shown, the answer being full: {left_out} more of {}",
                field(client, "client")
            ));
        }
    }
    let clients_left_out = data["clients_left_out"].as_u64().unwrap_or(0);
    if clients_left_out > 0 {
        notes.push(format!(
            "Not shown, the answer being full: {clients_left_out} more client(s)"
        ));
    }
    if data["in_grace"] == true {
        notes.push(
            "The grace period is on: clients are still taking back the locks they had".to_string(),
        );
    }
    notes.push(format!(
        "{} held, {} waiting",
        field(data, "held"),
        field(data, "waiting")
    ));
    let mut lines = Vec::new();
    if rows.len() > 1 {
        let mut widths = [0; 8];
        for row in &rows {
            for (width, cell) in widths.iter_mut().zip(row) {
                *width = cell.len().max(*width);
            }
        }
        for row in &rows {
            let cells = row.iter().zip(widths);
            let cells = cells.map(|(cell, width)| format!("{cell:<width$}"));
            let line = cells.collect::<Vec<_>>().join("  ");
            lines.push(line.trim_end().to_string());
        }
    }
    lines.extend(notes);
    Ok(lines.join("\n"))
}

/// Render a `locks clear` payload.
pub fn render_locks_clear(data: &Value, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(data)?);
    }
    let (says, what) = if data["dry_run"] == true {
        ("Dry-run: would clear", &data["would_clear"])
    } else {
        ("Cleared", data)
    };
    let mut line = format!(
        "{says} {}: {} held, {} waiting",
        field(what, "client"),
        field(what, "held"),
        field(what, "waiting")
    );
    if let Some(why) = data["record_kept"].as_str() {
        write!(line, "; its record is kept: {why}")?;
    }
    Ok(line)
}

/// Render a `metrics` payload.
///
/// Like `config show`, the human form IS the pretty JSON form for v1 — the
/// JSON snapshot is the surface (no table view). `--json` is accepted for
/// flag-surface consistency but does not change the output.
pub fn render_metrics(data: &Value, _json: bool) -> Result<String> {
    Ok(serde_json::to_string_pretty(data)?)
}

/// Render one JSON field for human output. A JSON string is unwrapped so it
/// prints without the surrounding quotes that `Value`'s `Display` would add;
/// other value kinds fall back to their JSON form.
fn field(data: &Value, key: &str) -> String {
    match data.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_status() -> Value {
        json!({
            "daemon_version": "0.1.0",
            "uptime_seconds": 1234,
            "bind_address": "0.0.0.0",
            "nfs_port": 2049,
            "mount_port": 20048,
            "portmap_port": 111,
            "log_level": "info",
            "locks": "on",
            "locks_frozen_seconds": null,
            "export_count": 2,
        })
    }

    #[test]
    fn render_status_json_round_trips() {
        let rendered = render_status(&sample_status(), true).expect("render json");
        let parsed: Value = serde_json::from_str(&rendered).expect("json round trip");
        assert_eq!(parsed, sample_status());
    }

    #[test]
    fn render_status_human_is_unquoted_and_labelled() {
        let rendered = render_status(&sample_status(), false).expect("render human");
        assert!(rendered.contains("Daemon version: 0.1.0"));
        assert!(rendered.contains("NFS port:       2049"));
        assert!(rendered.contains("Exports:        2"));
        // The human form must not leak JSON quoting around string values.
        assert!(!rendered.contains("\"0.1.0\""));
    }

    #[test]
    fn render_status_human_says_how_the_locks_are() {
        let line = |data: &Value| {
            let rendered = render_status(data, false).expect("render human");
            let of_locks = rendered.lines().find(|line| line.starts_with("Locks:"));
            of_locks.expect("a line for the locks").to_string()
        };
        let mut status = sample_status();
        assert_eq!(line(&status), "Locks:          on");
        status["locks"] = json!("frozen");
        status["locks_frozen_seconds"] = json!(42);
        assert_eq!(
            line(&status),
            "Locks:          frozen for 42s: none is granted, those held stay"
        );
    }

    #[test]
    fn render_version_human_lists_build_fields() {
        let data = json!({
            "daemon_version": "0.1.0",
            "build_commit": "abc123",
            "rustc_version": "1.91.0",
            "build_profile": "release",
        });
        let rendered = render_version(&data, false).expect("render human");
        assert!(rendered.contains("Build commit:   abc123"));
        assert!(rendered.contains("Build profile:  release"));
    }

    #[test]
    fn render_locks_list_names_what_it_leaves_out() {
        let lock = |start, end, export, state| {
            json!({ "export": export, "export_uid": 7, "inode": 12, "start": start, "end": end,
                "mode": "exclusive", "svid": 3, "state": state })
        };
        let data = json!({
            "enabled": true, "in_grace": true, "held": 5, "waiting": 1, "clients_left_out": 2,
            "clients": [
                { "client": "192.0.2.10/a", "protocol": "nlm", "held": 3, "waiting": 0,
                    "locks": [lock(0, json!(9), json!("/data"), "held")] },
                { "client": "192.0.2.11/bb", "protocol": "nlm", "held": 0, "waiting": 1,
                    "locks": [lock(5, Value::Null, Value::Null, "waiting")] },
            ],
        });
        let expected = "\
CLIENT         PROTOCOL  EXPORT            INODE  BYTES  MODE       SVID  STATE
192.0.2.10/a   nlm       /data             12     0-9    exclusive  3     held
192.0.2.11/bb  nlm       (removed, uid 7)  12     5-end  exclusive  3     waiting
Not shown, the answer being full: 2 more of 192.0.2.10/a
Not shown, the answer being full: 2 more client(s)
The grace period is on: clients are still taking back the locks they had
5 held, 1 waiting";
        assert_eq!(render_locks_list(&data, false).unwrap(), expected);
        let raw = render_locks_list(&data, true).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), data);

        let none = json!({ "enabled": true, "in_grace": false, "held": 0, "waiting": 0,
            "clients_left_out": 0, "clients": [] });
        assert_eq!(
            render_locks_list(&none, false).unwrap(),
            "0 held, 0 waiting"
        );
        let off = render_locks_list(&json!({ "enabled": false }), false).unwrap();
        assert!(off.contains("Locks are off"), "{off}");
        assert!(render_locks_list(&json!({}), false).is_err());
    }

    #[test]
    fn render_locks_clear_says_what_became_of_the_record() {
        let mut data = json!({ "client": "192.0.2.10/a", "held": 2, "waiting": 1,
            "record_kept": null });
        let human = |data: &Value| render_locks_clear(data, false).unwrap();
        assert_eq!(human(&data), "Cleared 192.0.2.10/a: 2 held, 1 waiting");
        data["record_kept"] = json!("why");
        assert!(human(&data).ends_with("; its record is kept: why"));
        let raw = render_locks_clear(&data, true).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), data);
        let dry = json!({ "dry_run": true, "would_succeed": true, "would_clear": data });
        assert_eq!(
            human(&dry),
            "Dry-run: would clear 192.0.2.10/a: 2 held, 1 waiting"
        );
    }

    #[test]
    fn field_falls_back_to_unknown_for_missing_key() {
        assert_eq!(field(&json!({}), "nope"), "unknown");
    }

    #[test]
    fn render_log_level_get_human_is_labelled_and_unquoted() {
        let data = json!({ "level": "debug" });
        let rendered = render_log_level_get(&data, false).expect("render human");
        assert_eq!(rendered, "Current log level: debug");
    }

    #[test]
    fn render_log_level_set_human_is_labelled() {
        let data = json!({ "level": "trace" });
        let rendered = render_log_level_set(&data, false).expect("render human");
        assert_eq!(rendered, "Log level set to trace");
    }

    #[test]
    fn render_log_level_json_round_trips() {
        let data = json!({ "level": "info" });
        let rendered = render_log_level_get(&data, true).expect("render json");
        let parsed: Value = serde_json::from_str(&rendered).expect("json round trip");
        assert_eq!(parsed, data);
    }

    /// `exports update` says each of the three keys, what it was and
    /// became in a dry run, what it is after an update.
    #[test]
    fn render_exports_update_says_every_key() {
        let keys = |read_only, clients: &[&str], insecure_ports| {
            json!({
                "read_only": read_only,
                "clients": clients,
                "insecure_ports": insecure_ports,
            })
        };
        let dry = json!({
            "dry_run": true,
            "would_update": {
                "uid": 1,
                "name": "/data",
                "from": keys(false, &["*"], false),
                "to": keys(true, &["192.0.2.0/24"], true),
            },
        });
        assert_eq!(
            render_exports_update(&dry, false).expect("render"),
            "Dry-run: would update export /data (uid 1): read_only = false -> true, \
             clients = [\"*\"] -> [\"192.0.2.0/24\"], insecure_ports = false -> true"
        );
        let mut done = keys(true, &["192.0.2.0/24"], false);
        done["uid"] = json!(1);
        done["name"] = json!("/data");
        assert_eq!(
            render_exports_update(&done, false).expect("render"),
            "Updated export /data (uid 1): read_only = true, clients = [\"192.0.2.0/24\"], \
             insecure_ports = false"
        );
    }

    // ----- `exports list` table-rendering tests. ------------------------
    // Cover the 0/1/many input rows so the dynamic column widths
    // (`uid_w`/`name_w`/`fsal_w`) are exercised in each regime: header
    // floor only (zero rows), header floor still dominates (one short
    // row), and content widening (long uid/name/fsal beats header).

    #[test]
    fn render_exports_list_empty_prints_header_only() {
        let data = json!({ "exports": [], "retired_uids": [] });
        let rendered = render_exports_list(&data, false).expect("render");
        // No rows → output is just the header line with header-width pads.
        assert_eq!(rendered.trim_end(), "UID  NAME  FSAL  READ-ONLY  SQUASH");
    }

    #[test]
    fn render_exports_list_one_row_aligned() {
        let data = json!({
            "exports": [
                { "uid": 1, "name": "/data", "fsal": "local", "read_only": false, "squash": "root" },
            ],
            "retired_uids": [],
        });
        let rendered = render_exports_list(&data, false).expect("render");
        // `/data` is wider than the `NAME` header (4 chars vs 5), so the
        // name column widens to 5; everything else is at the header floor.
        let expected = "UID  NAME   FSAL   READ-ONLY  SQUASH\n1    /data  local  false      root";
        assert_eq!(rendered.trim_end(), expected);
    }

    #[test]
    fn render_exports_list_many_rows_columns_align_to_widest() {
        // Mix a short row and a long row so the dynamic-width logic
        // actually has to widen each column past the header floor.
        let data = json!({
            "exports": [
                { "uid": 1, "name": "/d", "fsal": "local", "read_only": false, "squash": "none" },
                { "uid": 999999, "name": "/very/long/export/name", "fsal": "local", "read_only": true, "squash": "all" },
            ],
            "retired_uids": [],
        });
        let rendered = render_exports_list(&data, false).expect("render");
        let lines: Vec<&str> = rendered.lines().collect();
        // Header + 2 rows.
        assert_eq!(lines.len(), 3, "got: {rendered:?}");
        // Every line's READ-ONLY and SQUASH values must start at the same
        // column offset as their headers (SQUASH is the trailing field so
        // no padding follows it).
        let header = lines[0];
        let row1 = lines[1];
        let row2 = lines[2];
        let ro_col = header.find("READ-ONLY").expect("header has READ-ONLY");
        assert!(
            row1.starts_with("1   "),
            "uid column must left-pad to widest: {row1:?}"
        );
        assert_eq!(
            row1.get(ro_col..=ro_col),
            Some("f"),
            "row1 READ-ONLY must start at the header's READ-ONLY column: {row1:?}"
        );
        assert_eq!(
            row2.get(ro_col..=ro_col),
            Some("t"),
            "row2 READ-ONLY must start at the header's READ-ONLY column: {row2:?}"
        );
        let sq_col = header.find("SQUASH").expect("header has SQUASH");
        assert_eq!(row1.get(sq_col..), Some("none"), "{row1:?}");
        assert_eq!(row2.get(sq_col..), Some("all"), "{row2:?}");
    }
}

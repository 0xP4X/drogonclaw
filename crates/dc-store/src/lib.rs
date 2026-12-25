use dc_engine::{RunReport, Severity};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::fmt;
use std::path::Path;

const SCHEMA_VERSION: i64 = 2;

#[derive(Debug)]
pub enum StoreError {
    Sql(rusqlite::Error),
    Encode(serde_json::Error),
    Io(std::io::Error),
    Version(i64),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Sql(e) => write!(f, "database error: {e}"),
            StoreError::Encode(e) => write!(f, "cannot encode record: {e}"),
            StoreError::Io(e) => write!(f, "cannot prepare database directory: {e}"),
            StoreError::Version(v) => write!(f, "database schema {v} is newer than this version understands ({SCHEMA_VERSION}); upgrade DrogonClaw"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Sql(e)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Encode(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunSummary {
    pub id: i64,
    pub target: String,
    pub scope: String,
    pub started_ms: i64,
    pub ended_ms: i64,
    pub requests: i64,
    pub findings: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredFinding {
    pub check: String,
    pub title: String,
    pub severity: String,
    pub agent: String,
    pub url: String,
    pub param: Option<String>,
    pub status: i64,
    pub request: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunDetail {
    pub summary: RunSummary,
    pub findings: Vec<StoredFinding>,
    pub report_json: String,
}

pub struct Store {
    conn: Connection,
}

pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        Store::from_connection(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Store, StoreError> {
        Store::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Store, StoreError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS runs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 target TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 started_ms INTEGER NOT NULL,
                 ended_ms INTEGER NOT NULL,
                 requests INTEGER NOT NULL,
                 report_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS findings (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                 check_id TEXT NOT NULL,
                 title TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 agent TEXT NOT NULL,
                 url TEXT NOT NULL,
                 param TEXT,
                 status INTEGER NOT NULL,
                 request TEXT NOT NULL,
                 excerpt TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);",
        )?;
        conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?1)", params![SCHEMA_VERSION])?;
        let found: i64 = conn.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| r.get(0))?;
        if found > SCHEMA_VERSION {
            return Err(StoreError::Version(found));
        }
        Ok(Store { conn })
    }

    pub fn schema_version(&self) -> Result<i64, StoreError> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| r.get(0))?)
    }

    pub fn record_run(&mut self, report: &RunReport, scope: &str) -> Result<i64, StoreError> {
        let report_json = serde_json::to_string(report)?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO runs (target, scope, started_ms, ended_ms, requests, report_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![report.target, scope, report.started_ms, report.ended_ms, report.requests as i64, report_json],
        )?;
        let run_id = tx.last_insert_rowid();
        for f in &report.findings {
            tx.execute(
                "INSERT INTO findings (run_id, check_id, title, severity, agent, url, param, status, request, excerpt)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    run_id,
                    f.check,
                    f.title,
                    severity_label(f.severity),
                    f.agent,
                    f.url,
                    f.param,
                    f.evidence.status as i64,
                    f.evidence.request,
                    f.evidence.excerpt
                ],
            )?;
        }
        tx.commit()?;
        Ok(run_id)
    }

    pub fn list_runs(&self, limit: i64) -> Result<Vec<RunSummary>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.target, r.scope, r.started_ms, r.ended_ms, r.requests,
                    (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id)
             FROM runs r ORDER BY r.id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], summary_from_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn get_run(&self, id: i64) -> Result<Option<RunDetail>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT r.id, r.target, r.scope, r.started_ms, r.ended_ms, r.requests,
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id), r.report_json
                 FROM runs r WHERE r.id = ?1",
                params![id],
                |row| Ok((summary_from_row(row)?, row.get::<_, String>(7)?)),
            )
            .optional()?;
        let Some((summary, report_json)) = row else {
            return Ok(None);
        };
        let mut stmt = self.conn.prepare(
            "SELECT check_id, title, severity, agent, url, param, status, request, excerpt
             FROM findings WHERE run_id = ?1 ORDER BY id",
        )?;
        let findings = stmt
            .query_map(params![id], |row| {
                Ok(StoredFinding {
                    check: row.get(0)?,
                    title: row.get(1)?,
                    severity: row.get(2)?,
                    agent: row.get(3)?,
                    url: row.get(4)?,
                    param: row.get(5)?,
                    status: row.get(6)?,
                    request: row.get(7)?,
                    excerpt: row.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(RunDetail { summary, findings, report_json }))
    }
}

fn summary_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunSummary> {
    Ok(RunSummary {
        id: row.get(0)?,
        target: row.get(1)?,
        scope: row.get(2)?,
        started_ms: row.get(3)?,
        ended_ms: row.get(4)?,
        requests: row.get(5)?,
        findings: row.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dc_engine::{AgentReport, Evidence, Finding};

    fn report(findings: usize) -> RunReport {
        RunReport {
            target: "http://127.0.0.1:3000/".into(),
            scope: "127.0.0.1".into(),
            auth: "no credentials".into(),
            started_ms: 10,
            ended_ms: 20,
            requests: 42,
            open_ports: vec![3000],
            endpoints: vec![],
            agents: vec![AgentReport { name: "headers".into(), status: "ok".into(), requests: 1, findings, elapsed_ms: 3 }],
            findings: (0..findings)
                .map(|i| Finding {
                    check: format!("check-{i}"),
                    title: "t".into(),
                    severity: Severity::High,
                    agent: "inject-1".into(),
                    url: "http://127.0.0.1:3000/rest/products/search".into(),
                    param: Some("q".into()),
                    evidence: Evidence { request: "GET /rest/products/search?q=%27 HTTP/1.1".into(), status: 500, excerpt: "SQLITE_ERROR".into() },
                })
                .collect(),
        }
    }

    #[test]
    fn run_round_trips_with_findings_and_json() {
        let mut store = Store::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        let id = store.record_run(&report(2), "127.0.0.1").unwrap();
        let runs = store.list_runs(10).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].findings, 2);
        assert_eq!(runs[0].requests, 42);
        let detail = store.get_run(id).unwrap().unwrap();
        assert_eq!(detail.findings.len(), 2);
        assert_eq!(detail.findings[0].severity, "high");
        assert_eq!(detail.findings[0].param.as_deref(), Some("q"));
        assert!(detail.report_json.contains("SQLITE_ERROR"));
    }

    #[test]
    fn runs_list_newest_first_and_missing_is_none() {
        let mut store = Store::open_in_memory().unwrap();
        let a = store.record_run(&report(0), "a").unwrap();
        let b = store.record_run(&report(1), "b").unwrap();
        let ids: Vec<i64> = store.list_runs(10).unwrap().iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![b, a]);
        assert!(store.get_run(999).unwrap().is_none());
    }

    #[test]
    fn file_database_survives_reopen() {
        let dir = std::env::temp_dir().join(format!("dc-store-{}", dc_engine::model::now_ms()));
        let path = dir.join("runs.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.record_run(&report(1), "x").unwrap();
        }
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.list_runs(10).unwrap().len(), 1);
        drop(reopened);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_database_from_a_newer_version_is_refused() {
        let dir = std::env::temp_dir().join(format!("dc-store-newer-{}", dc_engine::model::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runs.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL); INSERT INTO meta VALUES ('schema_version', 99);").unwrap();
        }
        let err = Store::open(&path).err().expect("must refuse");
        assert!(err.to_string().contains("newer"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

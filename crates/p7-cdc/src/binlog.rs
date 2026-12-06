//! MySQL binlog transport for the P7 CDC control plane.
//!
//! The transport is deliberately split into two pieces:
//!
//! - Position/log discovery uses a dedicated MySQL connection (`SHOW BINARY
//!   LOGS`, `SHOW BINLOG EVENTS ... Previous_gtids`, and
//!   `@@GLOBAL.gtid_executed`/`gtid_purged`). It never serves a query.
//! - Raw binlog files are fetched with the external `mysqlbinlog
//!   --read-from-remote-server --raw` client because the MySQL server image does
//!   not ship that client. The password is only passed through `MYSQL_PWD`, never
//!   on the command line. Archive parsing is delegated to
//!   `mysql_common::binlog`; there is no custom binlog codec here.
//!
//! # Scope
//!
//! This is **one-shot catch-up** from a snapshot's `P0` GTID to the executed set
//! observed when the source is created. `next_event` returns `None` when the
//! planned files are drained. Continuous `--stop-never` tailing, a handler
//! 0-RPC path, and publication integration are follow-ups.
//!
//! # Failure behavior
//!
//! Retention loss, missing files, checksum failures, malformed events, unknown
//! tables, and unsupported row shapes become [`CdcEvent::Gap`] or
//! [`CdcEvent::Unknown`] so the applier invalidates the generation. They are
//! never skipped silently.
//!
//! # Row mapping
//!
//! Column ordinals come from the schema fingerprint, not from `binlog_row_metadata`
//! (the 8.4 default is `MINIMAL`). `binlog_row_image=FULL` is required so every
//! table column is present in every image. Generated columns such as
//! `records.name_reversed` appear in the row image but are dropped before a
//! [`RowImage`] is built; they are never treated as base facts.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mysql::prelude::Queryable;
use mysql::{Conn, OptsBuilder};
use mysql_common::binlog::consts::{BinlogChecksumAlg, BinlogVersion};
use mysql_common::binlog::events::{
    Event, EventData, OptionalMetaExtractor, QueryEvent, RowsEventData, TableMapEvent,
};
use mysql_common::binlog::{BinlogFileHeader, EventStreamReader};
use mysql_common::value::Value;

use crate::error::{CdcError, CdcResult};
use crate::events::{BinlogSource, CdcEvent, DdlEvent, GapEvent, RowChange};
use crate::gtid::{GtidSet, GtidUuid, Interval, TransactionGtid};
use crate::row::{CellValue, RowImage};
use crate::schema::{ColumnMetadata, SchemaMetadata, TableMetadata, TableName};

/// The dummy table id MySQL writes to release table maps at the end of a
/// statement.
const DUMMY_TABLE_ID: u64 = 0x00ff_ffff;

/// Configuration for the external-client binlog source.
///
/// `password` is never included in `Debug` output or error messages. The
/// external client receives it in `MYSQL_PWD`, not in argv.
#[derive(Clone)]
pub struct MysqlbinlogConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// Operator-visible source label. Used only for diagnostics and the
    /// temporary directory name; it is not a credential.
    pub source_id: String,
    /// Expected `@@GLOBAL.server_uuid`, when known from the snapshot metadata.
    pub expected_server_uuid: Option<String>,
    pub database: String,
    /// GTID position CDC resumes from (normally the snapshot's `P0`).
    pub start_gtid: GtidSet,
    /// Directory where raw binlog files are fetched. A unique per-source
    /// subdirectory is created below it.
    pub binlog_dir: PathBuf,
    /// Path to the `mysqlbinlog` client. The server image does not provide it.
    pub mysqlbinlog_path: PathBuf,
    /// Extra client arguments for TLS, for example
    /// `["--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=/etc/mysql/ca.pem"]`.
    /// Arguments that would put a password on the command line are rejected.
    pub ssl_args: Vec<String>,
    /// Keep fetched raw files for debugging instead of removing the run
    /// directory on drop.
    pub keep_binlogs: bool,
}

impl MysqlbinlogConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        user: impl Into<String>,
        password: impl Into<String>,
        database: impl Into<String>,
        start_gtid: GtidSet,
        binlog_dir: impl Into<PathBuf>,
    ) -> Self {
        let host = host.into();
        let source_id = format!("{host}:{port}");
        Self {
            host,
            port,
            user: user.into(),
            password: password.into(),
            source_id,
            expected_server_uuid: None,
            database: database.into(),
            start_gtid,
            binlog_dir: binlog_dir.into(),
            mysqlbinlog_path: PathBuf::from("mysqlbinlog"),
            ssl_args: Vec::new(),
            keep_binlogs: false,
        }
    }

    pub fn with_source_id(mut self, source_id: impl Into<String>) -> Self {
        self.source_id = source_id.into();
        self
    }

    pub fn with_expected_server_uuid(mut self, server_uuid: impl Into<String>) -> Self {
        self.expected_server_uuid = Some(server_uuid.into());
        self
    }

    pub fn with_mysqlbinlog_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.mysqlbinlog_path = path.into();
        self
    }

    pub fn with_ssl_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.ssl_args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_keep_binlogs(mut self, keep: bool) -> Self {
        self.keep_binlogs = keep;
        self
    }

    fn validate(&self) -> CdcResult<()> {
        if self.host.trim().is_empty() {
            return Err(CdcError::Configuration("MySQL host is empty".to_string()));
        }
        if self.user.trim().is_empty() {
            return Err(CdcError::Configuration("MySQL user is empty".to_string()));
        }
        if self.database.trim().is_empty() {
            return Err(CdcError::Configuration(
                "MySQL database is empty".to_string(),
            ));
        }
        if self.mysqlbinlog_path.as_os_str().is_empty() {
            return Err(CdcError::Configuration(
                "mysqlbinlog path is empty".to_string(),
            ));
        }
        for arg in &self.ssl_args {
            let lower = arg.to_ascii_lowercase();
            if lower.starts_with("--password") {
                return Err(CdcError::Configuration(
                    "do not put a MySQL password in ssl_args".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for MysqlbinlogConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MysqlbinlogConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("source_id", &self.source_id)
            .field("expected_server_uuid", &self.expected_server_uuid)
            .field("database", &self.database)
            .field("start_gtid", &self.start_gtid)
            .field("binlog_dir", &self.binlog_dir)
            .field("mysqlbinlog_path", &self.mysqlbinlog_path)
            .field("ssl_args", &self.ssl_args)
            .field("keep_binlogs", &self.keep_binlogs)
            .finish()
    }
}

struct BinlogFileInfo {
    name: String,
    previous_gtids: GtidSet,
}

struct MappedTable {
    raw: TableMapEvent<'static>,
    table: Option<TableName>,
}

struct PendingTransaction {
    gtid: TransactionGtid,
    changes: Vec<RowChange>,
    open: bool,
}

struct CurrentFile {
    buf: BufReader<File>,
    reader: EventStreamReader,
    path: PathBuf,
}

impl CurrentFile {
    fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        BinlogFileHeader::read(&mut file)?;
        Ok(Self {
            buf: BufReader::new(file),
            reader: EventStreamReader::new(BinlogVersion::Version4),
            path: path.to_path_buf(),
        })
    }

    fn read(&mut self) -> io::Result<Option<Event>> {
        if self.buf.fill_buf()?.is_empty() {
            return Ok(None);
        }
        self.reader.read(&mut self.buf)
    }
}

enum CurrentRead {
    End,
    Event(Event),
    Error(String),
}

/// One-shot MySQL binlog reader implementing [`BinlogSource`].
pub struct MysqlbinlogSource {
    config: MysqlbinlogConfig,
    schema: SchemaMetadata,
    start: GtidSet,
    executed: GtidSet,
    files: Vec<BinlogFileInfo>,
    next_file: usize,
    current: Option<CurrentFile>,
    table_maps: BTreeMap<u64, MappedTable>,
    pending: Option<PendingTransaction>,
    initial: Option<CdcEvent>,
    finished: bool,
    run_dir: PathBuf,
}

impl MysqlbinlogSource {
    /// Connects to the source, validates the ROW/FULL/GTID prerequisites, and
    /// plans the one-shot file set. This does not fetch any binlog file yet.
    pub fn new(config: MysqlbinlogConfig, schema: SchemaMetadata) -> CdcResult<Self> {
        config.validate()?;
        schema.validate_powerdns().map_err(CdcError::Schema)?;

        let mut conn = connect(&config)?;
        let server = read_server_state(&mut conn)?;
        validate_server_state(&config, &server)?;

        let executed = read_gtid(&mut conn, "gtid_executed")?;
        let purged = read_gtid(&mut conn, "gtid_purged")?;
        validate_start(&config.start_gtid, &executed)?;

        let files = read_files(&mut conn)?;
        let mut file_infos = Vec::with_capacity(files.len());
        for name in files {
            let previous_gtids = read_previous_gtids(&mut conn, &name)?;
            file_infos.push(BinlogFileInfo {
                name,
                previous_gtids,
            });
        }
        drop(conn);

        let mut initial = None;
        if !config.start_gtid.covers(&purged) {
            initial = Some(CdcEvent::Gap(GapEvent {
                missing: subtract_gtids(&purged, &config.start_gtid),
                reason: "required transactions were purged from the binary log".to_string(),
            }));
        } else if let Some(first) = file_infos.first() {
            if !config.start_gtid.covers(&first.previous_gtids) {
                initial = Some(CdcEvent::Gap(GapEvent {
                    missing: subtract_gtids(&first.previous_gtids, &config.start_gtid),
                    reason: "the oldest retained binlog starts after the requested position"
                        .to_string(),
                }));
            }
        } else if !config.start_gtid.covers(&executed) {
            initial = Some(CdcEvent::Gap(GapEvent {
                missing: subtract_gtids(&executed, &config.start_gtid),
                reason: "no binary logs are available to bridge the requested position".to_string(),
            }));
        }

        let next_file = if initial.is_some() {
            file_infos.len()
        } else {
            choose_start_file(&config.start_gtid, &file_infos, &executed)
                .unwrap_or(file_infos.len())
        };
        let finished = initial.is_none() && next_file >= file_infos.len();
        let start = config.start_gtid.clone();

        let run_dir = prepare_run_dir(&config)?;

        Ok(Self {
            config,
            schema,
            start,
            executed,
            files: file_infos,
            next_file,
            current: None,
            table_maps: BTreeMap::new(),
            pending: None,
            initial,
            finished,
            run_dir,
        })
    }

    /// Executed GTID set observed when this source was created.
    pub fn executed_gtid(&self) -> &GtidSet {
        &self.executed
    }

    /// Planned file names for this one-shot run, oldest first.
    pub fn planned_files(&self) -> impl Iterator<Item = &str> {
        self.files[self.next_file.min(self.files.len())..]
            .iter()
            .map(|file| file.name.as_str())
    }

    fn open_next_file(&mut self) -> Result<(), String> {
        let file = &self.files[self.next_file];
        let path = self.run_dir.join(&file.name);
        let _ = fs::remove_file(&path);
        let result = Command::new(&self.config.mysqlbinlog_path)
            .env("MYSQL_PWD", &self.config.password)
            .arg("--read-from-remote-server")
            .arg("--raw")
            .arg(format!("--host={}", self.config.host))
            .arg(format!("--port={}", self.config.port))
            .arg(format!("--user={}", self.config.user))
            .args(&self.config.ssl_args)
            .arg(format!("--result-file={}/", self.run_dir.display()))
            .arg(&file.name)
            .output();
        match result {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                let _ = fs::remove_file(&path);
                return Err(self.client_failure(
                    &file.name,
                    &output.status.to_string(),
                    &output.stderr,
                ));
            }
            Err(err) => {
                let _ = fs::remove_file(&path);
                return Err(format!(
                    "could not start {}: {}",
                    self.config.mysqlbinlog_path.display(),
                    redact(&err.to_string(), &self.config.password)
                ));
            }
        }
        self.table_maps.clear();
        match CurrentFile::open(&path) {
            Ok(current) => {
                self.current = Some(current);
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&path);
                Err(format!(
                    "could not open fetched binlog {}: {err}",
                    file.name
                ))
            }
        }
    }

    fn client_failure(&self, file: &str, status: &str, stderr: &[u8]) -> String {
        let text = String::from_utf8_lossy(stderr);
        let redacted = redact(text.trim(), &self.config.password);
        let detail = truncate(&redacted, 2048);
        format!("mysqlbinlog failed for {file} ({status}): {detail}")
    }

    fn close_current(&mut self) {
        if let Some(current) = self.current.take() {
            if !self.config.keep_binlogs {
                let _ = fs::remove_file(&current.path);
            }
        }
        self.table_maps.clear();
    }

    fn read_current(&mut self) -> CurrentRead {
        let Some(current) = self.current.as_mut() else {
            return CurrentRead::End;
        };
        match current.read() {
            Ok(Some(event)) => CurrentRead::Event(event),
            Ok(None) => CurrentRead::End,
            Err(err) => CurrentRead::Error(err.to_string()),
        }
    }

    fn missing_for_file(&self, index: usize) -> GtidSet {
        let next = self
            .files
            .get(index + 1)
            .map(|file| &file.previous_gtids)
            .unwrap_or(&self.executed);
        subtract_gtids(next, &self.start)
    }

    fn unknown(&self, reason: impl Into<String>) -> CdcEvent {
        CdcEvent::Unknown {
            gtid: self.pending.as_ref().map(|pending| pending.gtid.clone()),
            reason: reason.into(),
        }
    }

    fn transaction_is_applied(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| self.start.covers(&pending.gtid.as_set()))
    }

    fn handle_event(&mut self, event: &Event) -> CdcResult<Option<CdcEvent>> {
        let data = match event.read_data() {
            Ok(Some(data)) => data,
            Ok(None) => {
                return Ok(Some(self.unknown(format!(
                    "unknown binlog event type {}",
                    event.header().event_type_raw()
                ))))
            }
            Err(err) => {
                return Ok(Some(self.unknown(format!(
                    "could not decode binlog event type {}: {err}",
                    event.header().event_type_raw()
                ))))
            }
        };

        match data {
            EventData::GtidEvent(gtid) => self.on_gtid(gtid),
            EventData::AnonymousGtidEvent(_) => Ok(Some(
                self.unknown("anonymous GTID event while gtid_mode is required"),
            )),
            EventData::QueryEvent(query) => self.on_query(query),
            EventData::XidEvent(_) => Ok(self.on_commit()),
            EventData::TableMapEvent(table_map) => self.on_table_map(table_map),
            EventData::RowsEvent(rows) => self.on_rows(&rows),
            EventData::RotateEvent(_) => {
                self.table_maps.clear();
                Ok(None)
            }
            EventData::IncidentEvent(_) => Ok(Some(self.unknown("binlog incident event"))),
            EventData::TransactionPayloadEvent(_) => Ok(Some(
                self.unknown("compressed transaction payload events are not supported"),
            )),
            EventData::FormatDescriptionEvent(_)
            | EventData::PreviousGtidsEvent(_)
            | EventData::StopEvent
            | EventData::HeartbeatEvent
            | EventData::IgnorableEvent(_)
            | EventData::RowsQueryEvent(_)
            | EventData::IntvarEvent(_)
            | EventData::RandEvent(_) => Ok(None),
            _ => Ok(Some(self.unknown(format!(
                "unsupported binlog event type {}",
                event.header().event_type_raw()
            )))),
        }
    }

    fn on_gtid(
        &mut self,
        gtid: mysql_common::binlog::events::GtidEvent,
    ) -> CdcResult<Option<CdcEvent>> {
        if self.pending.is_some() {
            return Ok(Some(
                self.unknown("new GTID before the previous transaction completed"),
            ));
        }
        if gtid.is_tagged() {
            return Ok(Some(self.unknown("tagged GTIDs are not supported")));
        }
        let uuid = match GtidUuid::parse(&uuid_from_sid(&gtid.sid())) {
            Ok(uuid) => uuid,
            Err(err) => {
                return Ok(Some(
                    self.unknown(format!("GTID contains an invalid source UUID: {err}")),
                ))
            }
        };
        let gtid = match TransactionGtid::new(uuid, gtid.gno()) {
            Ok(gtid) => gtid,
            Err(err) => {
                return Ok(Some(
                    self.unknown(format!("GTID contains an invalid sequence: {err}")),
                ))
            }
        };
        self.pending = Some(PendingTransaction {
            gtid,
            changes: Vec::new(),
            open: false,
        });
        Ok(None)
    }

    fn on_query(&mut self, query: QueryEvent<'_>) -> CdcResult<Option<CdcEvent>> {
        let schema = query.schema().into_owned();
        let statement = query.query().into_owned();
        let trimmed = statement.trim();
        let lower = trimmed.to_ascii_lowercase();

        if self.pending.is_none() {
            return Ok(Some(
                self.unknown("query event does not belong to a GTID transaction"),
            ));
        }

        if starts_with_word(&lower, "begin") {
            let pending = self.pending.as_mut().expect("checked");
            if pending.open {
                return Ok(Some(self.unknown("BEGIN inside an open transaction")));
            }
            pending.open = true;
            return Ok(None);
        }

        if starts_with_word(&lower, "commit") {
            return Ok(self.on_commit());
        }

        if starts_with_word(&lower, "rollback") {
            if lower.contains(" to ") || lower.contains(" to savepoint") {
                return Ok(None);
            }
            return Ok(Some(self.unknown("ROLLBACK event in the binlog")));
        }

        if starts_with_word(&lower, "savepoint") || starts_with_word(&lower, "release") {
            return Ok(None);
        }

        let open = self.pending.as_ref().expect("checked").open;
        if open {
            if is_ddl_statement(&lower) {
                return Ok(Some(self.unknown(
                    "DDL inside an open row transaction has no safe boundary",
                )));
            }
            if references_consumed_table(trimmed) {
                return Ok(Some(self.unknown(
                    "statement-based query inside a row transaction touches a consumed table",
                )));
            }
            // Session/administrative statements inside a row transaction do not
            // change consumed rows. The row images carry the actual changes.
            return Ok(None);
        }

        if references_consumed_table(trimmed) {
            if is_dml_statement(&lower) {
                return Ok(Some(self.unknown(
                    "statement-based DML against a consumed table is not supported",
                )));
            }
            let pending = self.pending.take().expect("checked");
            if self.start.covers(&pending.gtid.as_set()) {
                return Ok(None);
            }
            return Ok(Some(CdcEvent::Ddl(DdlEvent {
                gtid: pending.gtid,
                schema: (!schema.is_empty()).then_some(schema),
                statement,
            })));
        }

        let pending = self.pending.take().expect("checked");
        if self.start.covers(&pending.gtid.as_set()) {
            return Ok(None);
        }
        Ok(Some(CdcEvent::Transaction {
            gtid: pending.gtid,
            changes: pending.changes,
        }))
    }

    fn on_commit(&mut self) -> Option<CdcEvent> {
        let Some(pending) = self.pending.take() else {
            return Some(CdcEvent::Unknown {
                gtid: None,
                reason: "commit event without a GTID transaction".to_string(),
            });
        };
        if self.start.covers(&pending.gtid.as_set()) {
            return None;
        }
        Some(CdcEvent::Transaction {
            gtid: pending.gtid,
            changes: pending.changes,
        })
    }

    fn on_table_map(&mut self, table_map: TableMapEvent<'_>) -> CdcResult<Option<CdcEvent>> {
        let table = if table_map
            .database_name()
            .eq_ignore_ascii_case(&self.config.database)
        {
            TableName::parse(&table_map.table_name())
        } else {
            None
        };

        if let Some(table_name) = table {
            let Some(metadata) = self.schema.table(table_name) else {
                return Ok(Some(self.unknown(format!(
                    "table map for consumed table {table_name} has no schema metadata"
                ))));
            };
            if table_map.columns_count() != metadata.columns.len() as u64 {
                return Ok(Some(self.unknown(format!(
                    "table map for {table_name} has {} columns but the schema has {}",
                    table_map.columns_count(),
                    metadata.columns.len()
                ))));
            }
            let columns = sorted_columns(metadata);
            for index in 0..columns.len() {
                match table_map.get_column_type(index) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        return Ok(Some(self.unknown(format!(
                            "table map for {table_name} is missing column {index}"
                        ))))
                    }
                    Err(err) => {
                        return Ok(Some(self.unknown(format!(
                            "table map for {table_name} has an invalid column {index}: {err}"
                        ))))
                    }
                }
            }
            match table_map_column_names(&table_map) {
                Ok(names) if !names.is_empty() => {
                    if names.len() != columns.len() {
                        return Ok(Some(self.unknown(format!(
                            "table map for {table_name} names {} columns but the schema has {}",
                            names.len(),
                            columns.len()
                        ))));
                    }
                    for (name, column) in names.iter().zip(columns.iter()) {
                        if !name.eq_ignore_ascii_case(&column.name) {
                            return Ok(Some(self.unknown(format!(
                                "table map for {table_name} column {name:?} does not match schema column {:?}",
                                column.name
                            ))));
                        }
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    return Ok(Some(self.unknown(format!(
                        "table map for {table_name} has malformed optional metadata: {err}"
                    ))))
                }
            }
        }

        self.table_maps.insert(
            table_map.table_id(),
            MappedTable {
                raw: table_map.into_owned(),
                table,
            },
        );
        Ok(None)
    }

    fn on_rows(&mut self, rows: &RowsEventData<'_>) -> CdcResult<Option<CdcEvent>> {
        let table_id = rows.table_id();
        if table_id == DUMMY_TABLE_ID {
            self.table_maps.clear();
            return Ok(None);
        }

        let Some(mapped) = self.table_maps.get(&table_id) else {
            return Ok(Some(self.unknown(format!(
                "row event references unknown table id {table_id}"
            ))));
        };
        let Some(table) = mapped.table else {
            // A row event for a table this control plane does not consume.
            return Ok(None);
        };

        if self.pending.is_none() {
            return Ok(Some(
                self.unknown("row event does not belong to a GTID transaction"),
            ));
        }

        if self.transaction_is_applied() {
            // The snapshot already includes this transaction. Still validate the
            // table map above; skip row materialization.
            return Ok(None);
        }

        let changes = {
            let Some(metadata) = self.schema.table(table) else {
                return Ok(Some(self.unknown(format!(
                    "no schema metadata for consumed table {table}"
                ))));
            };
            match decode_rows(rows, &mapped.raw, table, metadata) {
                Ok(changes) => changes,
                Err(err) => {
                    return Ok(Some(
                        self.unknown(format!("could not decode {table} rows: {err}")),
                    ))
                }
            }
        };

        let pending = self.pending.as_mut().expect("checked");
        pending.changes.extend(changes);
        Ok(None)
    }
}

impl BinlogSource for MysqlbinlogSource {
    fn next_event(&mut self) -> CdcResult<Option<CdcEvent>> {
        if let Some(event) = self.initial.take() {
            self.finished = true;
            return Ok(Some(event));
        }
        if self.finished {
            return Ok(None);
        }

        loop {
            if self.current.is_none() {
                if self.next_file >= self.files.len() {
                    self.finished = true;
                    if let Some(pending) = self.pending.take() {
                        if self.executed.covers(&pending.gtid.as_set()) {
                            return Ok(Some(CdcEvent::Unknown {
                                gtid: Some(pending.gtid),
                                reason: "binlog ended with an open committed transaction"
                                    .to_string(),
                            }));
                        }
                    }
                    return Ok(None);
                }
                if let Err(err) = self.open_next_file() {
                    self.finished = true;
                    let missing = self.missing_for_file(self.next_file);
                    return Ok(Some(CdcEvent::Gap(GapEvent {
                        missing,
                        reason: err,
                    })));
                }
                self.next_file += 1;
            }

            match self.read_current() {
                CurrentRead::End => {
                    if let Some(pending) = self.pending.take() {
                        if self.next_file < self.files.len() {
                            self.finished = true;
                            return Ok(Some(CdcEvent::Unknown {
                                gtid: Some(pending.gtid),
                                reason: "binlog file ended with an open transaction".to_string(),
                            }));
                        }
                        if self.executed.covers(&pending.gtid.as_set()) {
                            self.finished = true;
                            return Ok(Some(CdcEvent::Unknown {
                                gtid: Some(pending.gtid),
                                reason: "binlog ended with an open committed transaction"
                                    .to_string(),
                            }));
                        }
                        // An uncommitted tail of the active file is outside the
                        // executed-set target and is not part of this catch-up.
                    }
                    self.close_current();
                    continue;
                }
                CurrentRead::Error(err) => {
                    self.finished = true;
                    let missing = self.missing_for_file(self.next_file.saturating_sub(1));
                    return Ok(Some(CdcEvent::Gap(GapEvent {
                        missing,
                        reason: format!("could not read fetched binlog: {err}"),
                    })));
                }
                CurrentRead::Event(event) => {
                    if let Err(err) = verify_checksum(&event) {
                        self.finished = true;
                        let missing = self.missing_for_file(self.next_file.saturating_sub(1));
                        return Ok(Some(CdcEvent::Gap(GapEvent {
                            missing,
                            reason: err,
                        })));
                    }
                    match self.handle_event(&event) {
                        Ok(None) => continue,
                        Ok(Some(event)) => {
                            if matches!(
                                event,
                                CdcEvent::Ddl(_) | CdcEvent::Unknown { .. } | CdcEvent::Gap(_)
                            ) {
                                self.finished = true;
                            }
                            return Ok(Some(event));
                        }
                        Err(err) => {
                            self.finished = true;
                            let missing = self.missing_for_file(self.next_file.saturating_sub(1));
                            return Ok(Some(CdcEvent::Gap(GapEvent {
                                missing,
                                reason: err.to_string(),
                            })));
                        }
                    }
                }
            }
        }
    }

    fn start_position(&self) -> Option<&GtidSet> {
        Some(&self.start)
    }
}

impl fmt::Debug for MysqlbinlogSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MysqlbinlogSource")
            .field("config", &self.config)
            .field("start", &self.start)
            .field("executed", &self.executed)
            .field("files", &self.files.len())
            .field("next_file", &self.next_file)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Drop for MysqlbinlogSource {
    fn drop(&mut self) {
        self.close_current();
        if !self.config.keep_binlogs {
            let _ = fs::remove_dir_all(&self.run_dir);
        }
    }
}

fn connect(config: &MysqlbinlogConfig) -> CdcResult<Conn> {
    let opts = OptsBuilder::new()
        .ip_or_hostname(Some(config.host.clone()))
        .tcp_port(config.port)
        .user(Some(config.user.clone()))
        .pass(Some(config.password.clone()))
        .db_name(Some(config.database.clone()))
        .prefer_socket(false)
        .tcp_connect_timeout(Some(Duration::from_secs(15)));
    Conn::new(opts).map_err(|err| CdcError::Backend(redact(&err.to_string(), &config.password)))
}

struct ServerState {
    server_uuid: Option<String>,
}

fn read_server_state(conn: &mut Conn) -> CdcResult<ServerState> {
    let row: Option<(u8, String, String, String, String, String, String)> = conn
        .query_first(
            "SELECT @@log_bin, @@binlog_format, @@binlog_row_image, @@gtid_mode, \
                    @@enforce_gtid_consistency, @@binlog_row_metadata, @@binlog_checksum",
        )
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    let Some((log_bin, format, row_image, gtid_mode, enforce, row_metadata, checksum)) = row else {
        return Err(CdcError::Backend(
            "source did not return its binlog configuration".to_string(),
        ));
    };
    let server_uuid = conn
        .query_first::<String, _>("SELECT @@GLOBAL.server_uuid")
        .map_err(|err| CdcError::Backend(err.to_string()))?;

    if log_bin != 1 {
        return Err(CdcError::Configuration(
            "log_bin is not enabled".to_string(),
        ));
    }
    if !format.eq_ignore_ascii_case("ROW") {
        return Err(CdcError::Configuration(format!(
            "binlog_format is {format:?}, ROW is required"
        )));
    }
    if !row_image.eq_ignore_ascii_case("FULL") {
        return Err(CdcError::Configuration(format!(
            "binlog_row_image is {row_image:?}, FULL is required"
        )));
    }
    if !gtid_mode.eq_ignore_ascii_case("ON") {
        return Err(CdcError::Configuration(format!(
            "gtid_mode is {gtid_mode:?}, ON is required"
        )));
    }
    if !enforce.eq_ignore_ascii_case("ON") {
        return Err(CdcError::Configuration(format!(
            "enforce_gtid_consistency is {enforce:?}, ON is required"
        )));
    }
    if !(row_metadata.eq_ignore_ascii_case("MINIMAL") || row_metadata.eq_ignore_ascii_case("FULL"))
    {
        return Err(CdcError::Configuration(format!(
            "binlog_row_metadata is {row_metadata:?}, MINIMAL or FULL is required"
        )));
    }
    if !checksum.eq_ignore_ascii_case("CRC32") {
        return Err(CdcError::Configuration(format!(
            "binlog_checksum is {checksum:?}, CRC32 is required"
        )));
    }

    Ok(ServerState { server_uuid })
}

fn validate_server_state(config: &MysqlbinlogConfig, server: &ServerState) -> CdcResult<()> {
    if let Some(expected) = &config.expected_server_uuid {
        let actual = server.server_uuid.as_deref().unwrap_or("");
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(CdcError::Configuration(format!(
                "source server_uuid {actual:?} does not match expected {expected:?}"
            )));
        }
    }
    Ok(())
}

fn read_gtid(conn: &mut Conn, variable: &str) -> CdcResult<GtidSet> {
    let query = format!("SELECT @@GLOBAL.{variable}");
    let value: Option<String> = conn
        .query_first(query)
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    Ok(GtidSet::from_sql(value.as_deref()).map(|set| set.unwrap_or_default())?)
}

fn validate_start(start: &GtidSet, executed: &GtidSet) -> CdcResult<()> {
    if !executed.covers(start) {
        return Err(CdcError::Gap(format!(
            "start GTID {start} is not contained in the source executed set {executed}"
        )));
    }
    Ok(())
}

fn read_files(conn: &mut Conn) -> CdcResult<Vec<String>> {
    type LogRow = (String, u64, Option<String>);
    let rows: Vec<LogRow> = conn
        .query("SHOW BINARY LOGS")
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    let mut files = Vec::with_capacity(rows.len());
    for (name, _size, encrypted) in rows {
        if !valid_binlog_name(&name) {
            return Err(CdcError::Backend(format!(
                "source returned an invalid binlog file name {name:?}"
            )));
        }
        if encrypted
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("YES"))
        {
            return Err(CdcError::Configuration(format!(
                "encrypted binlog {name} is not supported"
            )));
        }
        files.push(name);
    }
    Ok(files)
}

fn read_previous_gtids(conn: &mut Conn, file: &str) -> CdcResult<GtidSet> {
    if !valid_binlog_name(file) {
        return Err(CdcError::Backend(format!(
            "invalid binlog file name {file:?}"
        )));
    }
    type EventRow = (String, u64, String, u32, u64, Option<String>);
    let query = format!("SHOW BINLOG EVENTS IN '{file}' LIMIT 2");
    let rows: Vec<EventRow> = conn
        .query(query)
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    for row in rows {
        if row.2.eq_ignore_ascii_case("Previous_gtids") {
            return Ok(GtidSet::from_sql(row.5.as_deref()).map(|set| set.unwrap_or_default())?);
        }
    }
    Ok(GtidSet::new())
}

fn choose_start_file(
    start: &GtidSet,
    files: &[BinlogFileInfo],
    executed: &GtidSet,
) -> Option<usize> {
    for (index, _) in files.iter().enumerate() {
        let next = files
            .get(index + 1)
            .map(|file| &file.previous_gtids)
            .unwrap_or(executed);
        if !start.covers(next) {
            return Some(index);
        }
    }
    None
}

fn prepare_run_dir(config: &MysqlbinlogConfig) -> CdcResult<PathBuf> {
    fs::create_dir_all(&config.binlog_dir).map_err(|err| {
        CdcError::Backend(format!(
            "could not create binlog directory {}: {err}",
            config.binlog_dir.display()
        ))
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let source = safe_component(&config.source_id);
    for attempt in 0..128_u32 {
        let path = config
            .binlog_dir
            .join(format!("{source}-{}-{nanos}-{attempt}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CdcError::Backend(format!(
                    "could not create binlog run directory {}: {err}",
                    path.display()
                )))
            }
        }
    }
    Err(CdcError::Backend(
        "could not create a unique binlog run directory".to_string(),
    ))
}

fn safe_component(value: &str) -> String {
    let mut output = String::new();
    for ch in value.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            output.push(ch);
        } else {
            output.push('_');
        }
    }
    if output.is_empty() {
        "source".to_string()
    } else {
        output
    }
}

fn verify_checksum(event: &Event) -> Result<(), String> {
    let algorithm = event
        .footer()
        .get_checksum_alg()
        .map_err(|err| format!("unknown binlog checksum algorithm: {err}"))?;
    let Some(algorithm) = algorithm else {
        return Ok(());
    };
    if algorithm == BinlogChecksumAlg::BINLOG_CHECKSUM_ALG_OFF {
        return Ok(());
    }
    let Some(stored) = event.checksum() else {
        return Ok(());
    };
    let computed = event.calc_checksum(algorithm);
    if u32::from_le_bytes(stored) != computed {
        return Err("binlog checksum mismatch".to_string());
    }
    Ok(())
}

fn decode_rows(
    rows: &RowsEventData<'_>,
    table_map: &TableMapEvent<'_>,
    table: TableName,
    metadata: &TableMetadata,
) -> Result<Vec<RowChange>, String> {
    let columns = sorted_columns(metadata);
    let expected = columns.len() as u64;
    if rows.num_columns() != expected {
        return Err(format!(
            "row event has {} columns but the schema has {expected}",
            rows.num_columns()
        ));
    }
    if let Some(image) = rows.columns_before_image() {
        if image.count_ones() != expected as usize {
            return Err(format!(
                "before-image has {} of {expected} columns; binlog_row_image=FULL is required",
                image.count_ones()
            ));
        }
    }
    if let Some(image) = rows.columns_after_image() {
        if image.count_ones() != expected as usize {
            return Err(format!(
                "after-image has {} of {expected} columns; binlog_row_image=FULL is required",
                image.count_ones()
            ));
        }
    }

    let mut changes = Vec::new();
    for row in rows.rows(table_map) {
        let (before, after) = row.map_err(|err| err.to_string())?;
        let before = before
            .map(|row| row_image(&row, table, &columns))
            .transpose()?;
        let after = after
            .map(|row| row_image(&row, table, &columns))
            .transpose()?;
        match (before, after) {
            (None, Some(after)) => changes.push(RowChange::Insert { table, after }),
            (Some(before), None) => changes.push(RowChange::Delete { table, before }),
            (Some(before), Some(after)) => changes.push(RowChange::Update {
                table,
                before,
                after,
            }),
            (None, None) => {
                return Err("row event has neither a before nor an after image".to_string())
            }
        }
    }
    Ok(changes)
}

fn row_image(
    row: &mysql_common::binlog::row::BinlogRow,
    table: TableName,
    columns: &[&ColumnMetadata],
) -> Result<RowImage, String> {
    let mut image = RowImage::new(table);
    for (index, column) in columns.iter().enumerate() {
        if column.is_generated() {
            // The generated value is present in the row image but is derived
            // from base columns. Never publish it as a base fact.
            continue;
        }
        let value = row.as_ref(index).ok_or_else(|| {
            format!(
                "FULL row image is missing column {} at ordinal {}",
                column.name, column.ordinal
            )
        })?;
        image.insert(column.name.clone(), cell_from_binlog(value)?);
    }
    Ok(image)
}

fn cell_from_binlog(
    value: &mysql_common::binlog::value::BinlogValue<'_>,
) -> Result<CellValue, String> {
    use mysql_common::binlog::value::BinlogValue;
    match value {
        BinlogValue::Value(Value::NULL) => Ok(CellValue::Null),
        BinlogValue::Value(Value::Bytes(bytes)) => Ok(CellValue::Bytes(bytes.clone())),
        BinlogValue::Value(Value::Int(value)) => {
            Ok(CellValue::Bytes(value.to_string().into_bytes()))
        }
        BinlogValue::Value(Value::UInt(value)) => {
            Ok(CellValue::Bytes(value.to_string().into_bytes()))
        }
        BinlogValue::Value(Value::Float(value)) => {
            Ok(CellValue::Bytes(value.to_string().into_bytes()))
        }
        BinlogValue::Value(Value::Double(value)) => {
            Ok(CellValue::Bytes(value.to_string().into_bytes()))
        }
        BinlogValue::Value(Value::Date(year, month, day, hour, minute, second, micros)) => {
            Ok(CellValue::Bytes(format_date(
                *year, *month, *day, *hour, *minute, *second, *micros,
            )))
        }
        BinlogValue::Value(Value::Time(negative, days, hour, minute, second, micros)) => {
            Ok(CellValue::Bytes(format_time(
                *negative, *days, *hour, *minute, *second, *micros,
            )))
        }
        BinlogValue::Jsonb(_) | BinlogValue::JsonDiff(_) => {
            Err("JSON/JSON-diff column values are not supported for consumed tables".to_string())
        }
    }
}

fn format_date(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    micros: u32,
) -> Vec<u8> {
    if micros == 0 {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}").into_bytes()
    } else {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{micros:06}")
            .into_bytes()
    }
}

fn format_time(
    negative: bool,
    days: u32,
    hour: u8,
    minute: u8,
    second: u8,
    micros: u32,
) -> Vec<u8> {
    let total_hours = days.saturating_mul(24).saturating_add(u32::from(hour));
    let sign = if negative { "-" } else { "" };
    if micros == 0 {
        format!("{sign}{total_hours:02}:{minute:02}:{second:02}").into_bytes()
    } else {
        format!("{sign}{total_hours:02}:{minute:02}:{second:02}.{micros:06}").into_bytes()
    }
}

fn sorted_columns(metadata: &TableMetadata) -> Vec<&ColumnMetadata> {
    let mut columns: Vec<&ColumnMetadata> = metadata.columns.iter().collect();
    columns.sort_by_key(|column| column.ordinal);
    columns
}

fn table_map_column_names(table_map: &TableMapEvent<'_>) -> io::Result<Vec<String>> {
    let extractor = OptionalMetaExtractor::new(table_map.iter_optional_meta())?;
    let mut names = Vec::new();
    for name in extractor.iter_column_name() {
        names.push(name?.name().into_owned());
    }
    Ok(names)
}

fn uuid_from_sid(sid: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in sid {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn subtract_gtids(base: &GtidSet, applied: &GtidSet) -> GtidSet {
    let mut missing = GtidSet::new();
    for uuid in base.uuids() {
        let Some(base_intervals) = base.intervals_for(uuid) else {
            continue;
        };
        let applied_intervals = applied.intervals_for(uuid).unwrap_or(&[]);
        for interval in base_intervals {
            let mut start = interval.start();
            let end = interval.end();
            for applied_interval in applied_intervals {
                if applied_interval.end() < start || applied_interval.start() > end {
                    continue;
                }
                if applied_interval.start() > start {
                    if let Ok(gap) = Interval::new(start, applied_interval.start() - 1) {
                        missing.insert_interval(uuid.clone(), gap);
                    }
                }
                start = applied_interval.end().saturating_add(1);
                if start > end {
                    break;
                }
            }
            if start <= end {
                if let Ok(gap) = Interval::new(start, end) {
                    missing.insert_interval(uuid.clone(), gap);
                }
            }
        }
    }
    missing
}

fn valid_binlog_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
        })
}

fn starts_with_word(text: &str, word: &str) -> bool {
    let Some(rest) = text.strip_prefix(word) else {
        return false;
    };
    rest.chars()
        .next()
        .is_none_or(|next| !is_identifier_byte(next))
}

fn contains_word(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(found) = lower[offset..].find(word) {
        let start = offset + found;
        let end = start + word.len();
        let before = start == 0 || !is_identifier_byte(lower.as_bytes()[start - 1] as char);
        let after = end == lower.len() || !is_identifier_byte(lower.as_bytes()[end] as char);
        if before && after {
            return true;
        }
        offset = end;
    }
    false
}

fn is_identifier_byte(byte: char) -> bool {
    byte.is_ascii_alphanumeric() || byte == '_' || byte == '$'
}

fn references_consumed_table(statement: &str) -> bool {
    contains_word(statement, "domains") || contains_word(statement, "records")
}

fn is_ddl_statement(lower: &str) -> bool {
    ["alter", "create", "drop", "truncate", "rename"]
        .iter()
        .any(|word| contains_word(lower, word))
}

fn is_dml_statement(lower: &str) -> bool {
    ["insert", "update", "delete", "replace", "load"]
        .iter()
        .any(|word| contains_word(lower, word))
}

fn redact(text: &str, password: &str) -> String {
    if password.is_empty() {
        text.to_string()
    } else {
        text.replace(password, "<redacted>")
    }
}

fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{IndexColumn, IndexMetadata};

    fn column(name: &str, ordinal: u32, generated: bool) -> ColumnMetadata {
        ColumnMetadata {
            name: name.to_string(),
            ordinal,
            column_type: "int".to_string(),
            nullable: true,
            default_value: None,
            extra: if generated {
                "STORED GENERATED".to_string()
            } else {
                String::new()
            },
            generation_expression: if generated {
                "reverse(`name`)".to_string()
            } else {
                String::new()
            },
            character_set: None,
            collation: None,
        }
    }

    fn table(name: TableName, columns: Vec<ColumnMetadata>) -> TableMetadata {
        TableMetadata {
            name,
            engine: Some("InnoDB".to_string()),
            columns,
            indexes: vec![IndexMetadata {
                name: "PRIMARY".to_string(),
                unique: true,
                index_type: "BTREE".to_string(),
                columns: vec![IndexColumn {
                    sequence: 1,
                    name: Some("id".to_string()),
                    expression: None,
                }],
            }],
        }
    }

    #[test]
    fn sid_formatting_is_canonical() {
        let sid = [
            0x5a, 0x3b, 0x6b, 0x75, 0xf1, 0x2d, 0x11, 0xf1, 0xa1, 0x74, 0xa6, 0x60, 0x01, 0xaa,
            0x3c, 0x8a,
        ];
        assert_eq!(uuid_from_sid(&sid), "5a3b6b75-f12d-11f1-a174-a66001aa3c8a");
    }

    #[test]
    fn word_matching_handles_backticks_and_suffixes() {
        assert!(contains_word(
            "ALTER TABLE `pdns`.`records` ADD x INT",
            "records"
        ));
        assert!(contains_word(
            "ALTER TABLE pdns.records ADD x INT",
            "records"
        ));
        assert!(contains_word("CREATE TABLE records (id INT)", "records"));
        assert!(!contains_word(
            "CREATE TABLE records_archive (id INT)",
            "records"
        ));
        assert!(!contains_word("CREATE TABLE myrecords (id INT)", "records"));
        assert!(starts_with_word("begin", "begin"));
        assert!(starts_with_word("begin /* xid=1 */", "begin"));
        assert!(!starts_with_word("beginning", "begin"));
        assert!(starts_with_word("commit", "commit"));
        assert!(!starts_with_word("commitment", "commit"));
    }

    #[test]
    fn query_classification_fails_closed_for_consumed_tables() {
        assert!(references_consumed_table(
            "use `pdns`; ALTER TABLE pdns.records ADD COLUMN x INT"
        ));
        assert!(!references_consumed_table(
            "CREATE TABLE other_table (id INT)"
        ));
        assert!(is_ddl_statement("alter table records add column x int"));
        assert!(is_dml_statement("insert into records values (1)"));
        assert!(is_dml_statement("delete from records where id=1"));
        assert!(!is_dml_statement("analyze table records"));
    }

    #[test]
    fn subtract_gtids_reports_only_uncovered_ranges() {
        let uuid: GtidUuid = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a".parse().unwrap();
        let base = GtidSet::parse(&format!("{uuid}:1-20")).unwrap();
        let applied = GtidSet::parse(&format!("{uuid}:1-5:10-12:20")).unwrap();
        let missing = subtract_gtids(&base, &applied);
        assert_eq!(missing.to_string(), format!("{uuid}:6-9:13-19"));
        assert_eq!(subtract_gtids(&applied, &base).to_string(), "");
    }

    #[test]
    fn start_file_is_the_first_file_with_uncovered_transactions() {
        let uuid: GtidUuid = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a".parse().unwrap();
        let files = vec![
            BinlogFileInfo {
                name: "binlog.000001".to_string(),
                previous_gtids: GtidSet::new(),
            },
            BinlogFileInfo {
                name: "binlog.000002".to_string(),
                previous_gtids: GtidSet::parse(&format!("{uuid}:1-5")).unwrap(),
            },
            BinlogFileInfo {
                name: "binlog.000003".to_string(),
                previous_gtids: GtidSet::parse(&format!("{uuid}:1-15")).unwrap(),
            },
        ];
        let executed = GtidSet::parse(&format!("{uuid}:1-25")).unwrap();
        let start = GtidSet::parse(&format!("{uuid}:1-10")).unwrap();
        assert_eq!(choose_start_file(&start, &files, &executed), Some(1));

        let covered = GtidSet::parse(&format!("{uuid}:1-25")).unwrap();
        assert_eq!(choose_start_file(&covered, &files, &executed), None);
    }

    #[test]
    fn cell_conversion_handles_powerdns_scalars() {
        use mysql_common::binlog::value::BinlogValue;
        assert_eq!(
            cell_from_binlog(&BinlogValue::Value(Value::Int(42))).unwrap(),
            CellValue::Bytes(b"42".to_vec())
        );
        assert_eq!(
            cell_from_binlog(&BinlogValue::Value(Value::Bytes(b"example".to_vec()))).unwrap(),
            CellValue::Bytes(b"example".to_vec())
        );
        assert_eq!(
            cell_from_binlog(&BinlogValue::Value(Value::NULL)).unwrap(),
            CellValue::Null
        );
    }

    #[test]
    fn generated_columns_are_not_base_facts() {
        let records = table(
            TableName::Records,
            vec![
                column("id", 1, false),
                column("name", 2, false),
                column("name_reversed", 3, true),
            ],
        );
        let columns = sorted_columns(&records);
        assert_eq!(columns.len(), 3);
        assert!(columns[2].is_generated());
    }

    #[test]
    fn config_debug_redacts_password() {
        let config = MysqlbinlogConfig::new(
            "127.0.0.1",
            3306,
            "cdc",
            "super-secret",
            "pdns",
            GtidSet::new(),
            "/tmp/p7-binlog-test",
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn binlog_names_and_redaction_are_restricted() {
        assert!(valid_binlog_name("binlog.000001"));
        assert!(!valid_binlog_name("../binlog.000001"));
        assert!(!valid_binlog_name("binlog/000001"));
        assert_eq!(
            redact("password=super-secret", "super-secret"),
            "password=<redacted>"
        );
    }

    #[test]
    fn config_rejects_password_arguments_on_the_client_command_line() {
        let config = MysqlbinlogConfig::new(
            "127.0.0.1",
            3306,
            "cdc",
            "secret",
            "pdns",
            GtidSet::new(),
            "/tmp/p7-binlog-test",
        )
        .with_ssl_args(["--ssl-mode=DISABLED", "--password=secret"]);
        assert!(matches!(config.validate(), Err(CdcError::Configuration(_))));
    }
}

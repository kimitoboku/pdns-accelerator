//! Row images, PowerDNS row conversion, and bounded zone assembly.
//!
//! Row images follow `binlog_row_image=FULL`: every base column is present and
//! the primary key identifies the row. Generated columns are accepted in the
//! image but dropped before conversion; base facts are always derived from the
//! schema metadata, never from a generated value.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use auth_storage::{
    parse_db_name, parse_record_content, MemoryZoneBuilder, Name, Rtype, StorageError, Ttl,
    ZoneSnapshot,
};

use crate::error::{CdcError, CdcResult};
use crate::schema::{SchemaMetadata, TableMetadata, TableName};

/// A single SQL scalar as carried by a row image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CellValue {
    Null,
    /// Textual scalar bytes for the column type. The MySQL transport is expected
    /// to provide the decoded text form (numeric columns as decimal text).
    Bytes(Vec<u8>),
}

impl CellValue {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Null => None,
            Self::Bytes(bytes) => Some(bytes),
        }
    }
}

/// A full row image for one table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowImage {
    pub table: TableName,
    values: BTreeMap<String, CellValue>,
}

impl RowImage {
    pub fn new(table: TableName) -> Self {
        Self {
            table,
            values: BTreeMap::new(),
        }
    }

    pub fn from_values(
        table: TableName,
        values: impl IntoIterator<Item = (impl Into<String>, CellValue)>,
    ) -> Self {
        let mut image = Self::new(table);
        for (name, value) in values {
            image.values.insert(name.into(), value);
        }
        image
    }

    pub fn insert(&mut self, name: impl Into<String>, value: CellValue) {
        self.values.insert(name.into(), value);
    }

    pub fn value(&self, name: &str) -> Option<&CellValue> {
        self.values
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Validates the image against a table shape, drops generated columns, and
    /// returns canonical base-column values keyed by the schema column name.
    fn canonical_base_values(
        &self,
        table: &TableMetadata,
    ) -> CdcResult<BTreeMap<String, CellValue>> {
        if self.table != table.name {
            return Err(CdcError::InvalidEvent(format!(
                "row image for {} used as {}",
                self.table, table.name
            )));
        }

        let mut canonical = BTreeMap::new();
        for (name, value) in &self.values {
            let Some(column) = table.column(name) else {
                return Err(CdcError::InvalidEvent(format!(
                    "row image for {} has unknown column {name}",
                    table.name
                )));
            };
            if column.is_generated() {
                continue;
            }
            canonical.insert(column.name.clone(), value.clone());
        }

        for column in table.base_columns() {
            if !canonical.contains_key(&column.name) {
                return Err(CdcError::InvalidEvent(format!(
                    "row image for {} is missing base column {}",
                    table.name, column.name
                )));
            }
        }
        Ok(canonical)
    }

    pub fn to_domain(&self, schema: &SchemaMetadata) -> CdcResult<StoredDomain> {
        let table = schema
            .domains()
            .ok_or_else(|| CdcError::Schema("domains table metadata is missing".to_string()))?;
        let values = self.canonical_base_values(table)?;
        let id = require_i64(&values, "id")?;
        let name = require_string(&values, "name")?;
        Ok(StoredDomain { id, name })
    }

    pub fn to_record(&self, schema: &SchemaMetadata) -> CdcResult<StoredRecord> {
        let table = schema
            .records()
            .ok_or_else(|| CdcError::Schema("records table metadata is missing".to_string()))?;
        let values = self.canonical_base_values(table)?;
        Ok(StoredRecord {
            id: require_i64(&values, "id")?,
            domain_id: optional_i64(&values, "domain_id")?,
            name: optional_string(&values, "name")?,
            rtype: optional_string(&values, "type")?,
            content: optional_string(&values, "content")?,
            ttl: optional_i64(&values, "ttl")?,
            prio: optional_i64(&values, "prio")?,
            disabled: optional_i64(&values, "disabled")?,
            auth: optional_i64(&values, "auth")?,
        })
    }
}

/// The base facts needed from a `domains` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDomain {
    pub id: i64,
    pub name: String,
}

impl StoredDomain {
    /// Builds a full base-column image, useful for synthetic sources and tests.
    pub fn to_row_image(&self) -> RowImage {
        RowImage::from_values(
            TableName::Domains,
            [
                ("id", i64_cell(self.id)),
                ("name", string_cell(&self.name)),
                ("master", CellValue::Null),
                ("last_check", CellValue::Null),
                ("type", string_cell("NATIVE")),
                ("notified_serial", CellValue::Null),
                ("account", CellValue::Null),
                ("options", CellValue::Null),
                ("catalog", CellValue::Null),
            ],
        )
    }
}

/// The base facts needed from a `records` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRecord {
    pub id: i64,
    pub domain_id: Option<i64>,
    pub name: Option<String>,
    pub rtype: Option<String>,
    pub content: Option<String>,
    pub ttl: Option<i64>,
    pub prio: Option<i64>,
    pub disabled: Option<i64>,
    pub auth: Option<i64>,
}

impl StoredRecord {
    pub fn is_disabled(&self) -> bool {
        self.disabled.is_some_and(|value| value != 0)
    }

    /// Builds a full base-column image, useful for synthetic sources and tests.
    pub fn to_row_image(&self) -> RowImage {
        RowImage::from_values(
            TableName::Records,
            [
                ("id", i64_cell(self.id)),
                ("domain_id", optional_i64_cell(self.domain_id)),
                ("name", optional_string_cell(self.name.as_deref())),
                ("type", optional_string_cell(self.rtype.as_deref())),
                ("content", optional_string_cell(self.content.as_deref())),
                ("ttl", optional_i64_cell(self.ttl)),
                ("prio", optional_i64_cell(self.prio)),
                ("disabled", optional_i64_cell(self.disabled)),
                ("ordername", CellValue::Null),
                ("auth", optional_i64_cell(self.auth)),
            ],
        )
    }
}

/// Explicit limits applied while materializing rows into immutable zones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildBounds {
    pub max_zones: u64,
    pub max_records: u64,
    pub max_names: u64,
    pub max_content_bytes: u64,
}

impl Default for BuildBounds {
    fn default() -> Self {
        Self {
            max_zones: 100_000,
            max_records: 10_000_000,
            max_names: 10_000_000,
            max_content_bytes: 1 << 30,
        }
    }
}

impl BuildBounds {
    fn check(resource: &'static str, value: u64, limit: u64) -> CdcResult<()> {
        if value > limit {
            return Err(CdcError::BoundExceeded { resource, limit });
        }
        Ok(())
    }
}

/// Materializes typed rows into immutable zone snapshots.
///
/// Disabled rows are excluded exactly like the SQL reference adapter. `auth=0`
/// rows are retained because they are referral glue in the PowerDNS schema; the
/// existing C++/SQL adapters also include them.
pub fn build_zones(
    domains: &[StoredDomain],
    records: &[StoredRecord],
    bounds: &BuildBounds,
) -> CdcResult<Vec<ZoneSnapshot>> {
    BuildBounds::check("zones", domains.len() as u64, bounds.max_zones)?;
    BuildBounds::check("records", records.len() as u64, bounds.max_records)?;

    let content_bytes = records.iter().fold(0u64, |total, record| {
        total
            .saturating_add(record.name.as_deref().map_or(0, str::len) as u64)
            .saturating_add(record.content.as_deref().map_or(0, str::len) as u64)
    });
    BuildBounds::check("content bytes", content_bytes, bounds.max_content_bytes)?;

    let mut by_domain: BTreeMap<i64, Vec<&StoredRecord>> = BTreeMap::new();
    let mut domain_names = BTreeSet::new();
    for domain in domains {
        if !domain_names.insert(domain.id) {
            return Err(CdcError::Storage(StorageError::InvalidData(format!(
                "duplicate domain id {}",
                domain.id
            ))));
        }
    }
    for record in records {
        let Some(domain_id) = record.domain_id else {
            return Err(CdcError::Storage(StorageError::InvalidData(format!(
                "record {} has no domain_id",
                record.id
            ))));
        };
        if !domain_names.contains(&domain_id) {
            return Err(CdcError::Storage(StorageError::InvalidData(format!(
                "record {} references unknown domain {domain_id}",
                record.id
            ))));
        }
        by_domain.entry(domain_id).or_default().push(record);
    }

    let mut zones = Vec::with_capacity(domains.len());
    let mut total_names = 0u64;
    let mut sorted_domains: Vec<&StoredDomain> = domains.iter().collect();
    sorted_domains.sort_by_key(|domain| domain.id);
    for domain in sorted_domains {
        let apex = parse_db_name(&domain.name)?;
        let mut builder = MemoryZoneBuilder::new(domain.id, apex.clone())?;
        if let Some(rows) = by_domain.get(&domain.id) {
            let mut rows: Vec<&StoredRecord> = rows.clone();
            rows.sort_by_key(|record| record.id);
            for row in rows {
                insert_record_row(&mut builder, row, &apex)?;
            }
        }
        let zone = builder.build()?.snapshot();
        total_names = total_names
            .saturating_add((zone.iter_nodes().count() + zone.iter_ents().count()) as u64);
        BuildBounds::check("names", total_names, bounds.max_names)?;
        zones.push(zone);
    }
    Ok(zones)
}

fn insert_record_row(
    builder: &mut MemoryZoneBuilder,
    row: &StoredRecord,
    apex: &Name,
) -> CdcResult<()> {
    if row.is_disabled() {
        return Ok(());
    }
    let name = row.name.as_deref().ok_or_else(|| {
        CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has NULL name",
            row.id
        )))
    })?;
    let owner = parse_db_name(name)?;

    let Some(rtype) = row.rtype.as_deref() else {
        builder.insert_ent(owner)?;
        return Ok(());
    };
    let rtype = rtype.trim();
    if rtype.is_empty() {
        return Err(CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has an empty type string",
            row.id
        ))));
    }
    let rtype = Rtype::from_str(rtype).map_err(|_| {
        CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has unknown type {rtype:?}",
            row.id
        )))
    })?;
    let ttl = row.ttl.ok_or_else(|| {
        CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has NULL TTL",
            row.id
        )))
    })?;
    let ttl = u32::try_from(ttl).map_err(|_| {
        CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has invalid TTL {ttl}",
            row.id
        )))
    })?;
    let content = row.content.as_deref().ok_or_else(|| {
        CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has NULL content",
            row.id
        )))
    })?;
    if content.trim().is_empty() {
        return Err(CdcError::Storage(StorageError::InvalidData(format!(
            "record {} has empty content",
            row.id
        ))));
    }

    let content = match rtype {
        Rtype::MX | Rtype::SRV => {
            let prio = row.prio.unwrap_or(0);
            if prio < 0 {
                return Err(CdcError::Storage(StorageError::InvalidData(format!(
                    "record {} has negative priority {prio}",
                    row.id
                ))));
            }
            format!("{prio} {content}")
        }
        _ => content.to_string(),
    };
    let record = parse_record_content(&owner, Ttl::from_secs(ttl), rtype, &content, apex)?;
    builder.insert_record(record)?;
    Ok(())
}

fn require_i64(values: &BTreeMap<String, CellValue>, name: &str) -> CdcResult<i64> {
    optional_i64(values, name)?
        .ok_or_else(|| CdcError::InvalidEvent(format!("required id column {name} is NULL")))
}

fn optional_i64(values: &BTreeMap<String, CellValue>, name: &str) -> CdcResult<Option<i64>> {
    let Some(value) = values.get(name) else {
        return Ok(None);
    };
    let Some(bytes) = value.as_bytes() else {
        return Ok(None);
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CdcError::InvalidEvent(format!("column {name} is not valid UTF-8")))?;
    let parsed = text.parse::<i64>().map_err(|_| {
        CdcError::InvalidEvent(format!("column {name} is not an integer: {text:?}"))
    })?;
    Ok(Some(parsed))
}

fn require_string(values: &BTreeMap<String, CellValue>, name: &str) -> CdcResult<String> {
    optional_string(values, name)?
        .ok_or_else(|| CdcError::InvalidEvent(format!("required column {name} is NULL")))
}

fn optional_string(values: &BTreeMap<String, CellValue>, name: &str) -> CdcResult<Option<String>> {
    let Some(value) = values.get(name) else {
        return Ok(None);
    };
    let Some(bytes) = value.as_bytes() else {
        return Ok(None);
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CdcError::InvalidEvent(format!("column {name} is not valid UTF-8")))?;
    Ok(Some(text.to_string()))
}

fn i64_cell(value: i64) -> CellValue {
    CellValue::Bytes(value.to_string().into_bytes())
}

fn optional_i64_cell(value: Option<i64>) -> CellValue {
    value.map_or(CellValue::Null, i64_cell)
}

fn string_cell(value: &str) -> CellValue {
    CellValue::Bytes(value.as_bytes().to_vec())
}

fn optional_string_cell(value: Option<&str>) -> CellValue {
    value.map_or(CellValue::Null, string_cell)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{ColumnMetadata, IndexColumn, IndexMetadata, SchemaMetadata};

    fn column(name: &str, ordinal: u32, generated: bool) -> ColumnMetadata {
        ColumnMetadata {
            name: name.to_string(),
            ordinal,
            column_type: "text".to_string(),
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

    fn pk() -> IndexMetadata {
        IndexMetadata {
            name: "PRIMARY".to_string(),
            unique: true,
            index_type: "BTREE".to_string(),
            columns: vec![IndexColumn {
                sequence: 1,
                name: Some("id".to_string()),
                expression: None,
            }],
        }
    }

    fn schema() -> SchemaMetadata {
        let domain_columns = vec![
            column("id", 1, false),
            column("name", 2, false),
            column("master", 3, false),
            column("last_check", 4, false),
            column("type", 5, false),
            column("notified_serial", 6, false),
            column("account", 7, false),
            column("options", 8, false),
            column("catalog", 9, false),
        ];
        let mut record_columns = vec![
            column("id", 1, false),
            column("domain_id", 2, false),
            column("name", 3, false),
            column("type", 4, false),
            column("content", 5, false),
            column("ttl", 6, false),
            column("prio", 7, false),
            column("disabled", 8, false),
            column("ordername", 9, false),
            column("auth", 10, false),
        ];
        record_columns.push(column("name_reversed", 11, true));
        let mut tables = BTreeMap::new();
        tables.insert(
            TableName::Domains,
            TableMetadata {
                name: TableName::Domains,
                engine: Some("InnoDB".to_string()),
                columns: domain_columns,
                indexes: vec![pk()],
            },
        );
        tables.insert(
            TableName::Records,
            TableMetadata {
                name: TableName::Records,
                engine: Some("InnoDB".to_string()),
                columns: record_columns,
                indexes: vec![pk()],
            },
        );
        SchemaMetadata::new(tables)
    }

    fn record(id: i64, name: &str, rtype: Option<&str>, content: &str) -> StoredRecord {
        StoredRecord {
            id,
            domain_id: Some(1),
            name: Some(name.to_string()),
            rtype: rtype.map(str::to_string),
            content: Some(content.to_string()),
            ttl: Some(300),
            prio: Some(0),
            disabled: Some(0),
            auth: Some(1),
        }
    }

    #[test]
    fn generated_column_is_ignored_and_missing_base_is_an_error() {
        let schema = schema();
        let mut image = record(1, "www.example.com", Some("A"), "192.0.2.1").to_row_image();
        image.insert("name_reversed", string_cell("moc.elpmaxe.www"));
        let row = image.to_record(&schema).unwrap();
        assert_eq!(row.id, 1);

        let mut missing = record(1, "www.example.com", Some("A"), "192.0.2.1").to_row_image();
        missing.values.remove("auth");
        assert!(missing.to_record(&schema).is_err());
    }

    #[test]
    fn unknown_base_column_is_rejected() {
        let schema = schema();
        let mut image = record(1, "www.example.com", Some("A"), "192.0.2.1").to_row_image();
        image.insert("unexpected_column", CellValue::Null);
        assert!(image.to_record(&schema).is_err());
    }

    #[test]
    fn builds_priority_ent_disabled_and_auth_zero_rows() {
        let domains = vec![StoredDomain {
            id: 1,
            name: "example.com".to_string(),
        }];
        let mut records = vec![
            record(
                1,
                "example.com",
                Some("SOA"),
                "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
            ),
            record(2, "example.com", Some("NS"), "ns1.example.com."),
            record(3, "www.example.com", Some("A"), "192.0.2.10"),
            record(4, "mail.example.com", Some("MX"), "mail.example.com."),
            record(
                5,
                "srv.example.com",
                Some("SRV"),
                "5 443 target.example.com.",
            ),
            record(6, "ent.example.com", None, ""),
            record(7, "disabled.example.com", Some("A"), "192.0.2.11"),
            record(8, "glue.example.com", Some("A"), "192.0.2.12"),
        ];
        records[3].prio = Some(10);
        records[4].prio = Some(20);
        records[6].disabled = Some(1);
        records[7].auth = Some(0);

        let zones = build_zones(&domains, &records, &BuildBounds::default()).unwrap();
        assert_eq!(zones.len(), 1);
        let zone = &zones[0];
        let context = zone.context();
        assert_eq!(context.id, 1);
        assert!(zone.iter_nodes().any(|(name, rrsets)| {
            name.to_string() == "mail.example.com"
                && rrsets.iter().any(|rrset| {
                    rrset.rtype() == Rtype::MX && rrset.data[0].to_string().starts_with("10 ")
                })
        }));
        assert!(zone.iter_nodes().any(|(name, rrsets)| {
            name.to_string() == "srv.example.com"
                && rrsets.iter().any(|rrset| {
                    rrset.rtype() == Rtype::SRV
                        && rrset.data[0].to_string().starts_with("20 5 443 ")
                })
        }));
        assert!(zone
            .iter_ents()
            .any(|name| name.to_string() == "ent.example.com"));
        assert!(!zone
            .iter_nodes()
            .any(|(name, _)| name.to_string() == "disabled.example.com"));
        assert!(zone
            .iter_nodes()
            .any(|(name, _)| name.to_string() == "glue.example.com"));
    }

    #[test]
    fn bounds_and_orphan_rows_fail_explicitly() {
        let domains = vec![StoredDomain {
            id: 1,
            name: "example.com".to_string(),
        }];
        let records = vec![record(
            1,
            "example.com",
            Some("SOA"),
            "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
        )];
        let bounds = BuildBounds {
            max_records: 0,
            ..BuildBounds::default()
        };
        assert!(matches!(
            build_zones(&domains, &records, &bounds),
            Err(CdcError::BoundExceeded { .. })
        ));

        let mut orphan = records.clone();
        orphan[0].domain_id = Some(99);
        assert!(build_zones(&domains, &orphan, &BuildBounds::default()).is_err());
    }

    #[test]
    fn invalid_types_and_ttls_fail_closed() {
        let domains = vec![StoredDomain {
            id: 1,
            name: "example.com".to_string(),
        }];
        let soa = record(
            1,
            "example.com",
            Some("SOA"),
            "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
        );

        let mut empty_type = soa.clone();
        empty_type.id = 2;
        empty_type.name = Some("bad.example.com".to_string());
        empty_type.rtype = Some(String::new());
        assert!(build_zones(
            &domains,
            &[soa.clone(), empty_type],
            &BuildBounds::default()
        )
        .is_err());

        let mut unknown_type = soa.clone();
        unknown_type.id = 3;
        unknown_type.name = Some("bad.example.com".to_string());
        unknown_type.rtype = Some("NOTATYPE".to_string());
        assert!(build_zones(
            &domains,
            &[soa.clone(), unknown_type],
            &BuildBounds::default()
        )
        .is_err());

        let mut bad_ttl = soa.clone();
        bad_ttl.id = 4;
        bad_ttl.name = Some("bad.example.com".to_string());
        bad_ttl.ttl = Some(-1);
        assert!(build_zones(&domains, &[soa, bad_ttl], &BuildBounds::default()).is_err());
    }
}

//! PowerDNS schema metadata and a change-detecting fingerprint.
//!
//! The fingerprint is derived from `information_schema.columns` and
//! `information_schema.statistics` for `domains` and `records`. It includes
//! column order, types, nullability, generated-column metadata, primary keys,
//! and every secondary index (including the optional ADR 0007 reverse-name
//! column and `domain_id_name_reversed` index). Any DDL that changes this shape
//! changes the fingerprint and therefore invalidates an in-flight generation.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

/// The two PowerDNS tables the control plane consumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableName {
    Domains,
    Records,
}

impl TableName {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domains => "domains",
            Self::Records => "records",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        if text.eq_ignore_ascii_case("domains") {
            Some(Self::Domains)
        } else if text.eq_ignore_ascii_case("records") {
            Some(Self::Records)
        } else {
            None
        }
    }
}

impl fmt::Display for TableName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One `information_schema.columns` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnMetadata {
    pub name: String,
    pub ordinal: u32,
    pub column_type: String,
    pub nullable: bool,
    pub default_value: Option<String>,
    pub extra: String,
    pub generation_expression: String,
    pub character_set: Option<String>,
    pub collation: Option<String>,
}

impl ColumnMetadata {
    /// Generated columns are present in row images but are never base facts.
    pub fn is_generated(&self) -> bool {
        self.extra.to_ascii_uppercase().contains("GENERATED")
            || !self.generation_expression.is_empty()
    }
}

/// One column position within an index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexColumn {
    pub sequence: u32,
    pub name: Option<String>,
    pub expression: Option<String>,
}

/// One `information_schema.statistics` index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexMetadata {
    pub name: String,
    pub unique: bool,
    pub index_type: String,
    pub columns: Vec<IndexColumn>,
}

/// Metadata for one PowerDNS table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableMetadata {
    pub name: TableName,
    pub engine: Option<String>,
    pub columns: Vec<ColumnMetadata>,
    pub indexes: Vec<IndexMetadata>,
}

impl TableMetadata {
    pub fn column(&self, name: &str) -> Option<&ColumnMetadata> {
        self.columns
            .iter()
            .find(|column| column.name.eq_ignore_ascii_case(name))
    }

    pub fn has_column(&self, name: &str) -> bool {
        self.column(name).is_some()
    }

    pub fn base_columns(&self) -> impl Iterator<Item = &ColumnMetadata> {
        self.columns.iter().filter(|column| !column.is_generated())
    }

    pub fn generated_columns(&self) -> impl Iterator<Item = &ColumnMetadata> {
        self.columns.iter().filter(|column| column.is_generated())
    }

    pub fn index(&self, name: &str) -> Option<&IndexMetadata> {
        self.indexes
            .iter()
            .find(|index| index.name.eq_ignore_ascii_case(name))
    }

    pub fn has_index(&self, name: &str) -> bool {
        self.index(name).is_some()
    }

    pub fn primary_key(&self) -> Option<&IndexMetadata> {
        self.indexes
            .iter()
            .find(|index| index.name.eq_ignore_ascii_case("PRIMARY"))
    }

    pub fn primary_key_columns(&self) -> Vec<String> {
        self.primary_key()
            .map(|index| {
                index
                    .columns
                    .iter()
                    .filter_map(|column| column.name.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn require_columns(&self, names: &[&str]) -> Result<(), String> {
        for name in names {
            if !self.has_column(name) {
                return Err(format!("{} is missing required column {name}", self.name));
            }
        }
        Ok(())
    }

    pub fn require_primary_key(&self, expected: &[&str]) -> Result<(), String> {
        let actual = self.primary_key_columns();
        if actual.len() != expected.len()
            || !actual
                .iter()
                .zip(expected)
                .all(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
        {
            return Err(format!(
                "{} primary key is {actual:?}, expected {expected:?}",
                self.name
            ));
        }
        Ok(())
    }

    fn fingerprint(&self, hasher: &mut FingerprintHasher) {
        hasher.field(b"table", self.name.as_str().as_bytes());
        hasher.field(b"engine", self.engine.as_deref().unwrap_or("").as_bytes());

        let mut columns: Vec<&ColumnMetadata> = self.columns.iter().collect();
        columns.sort_by_key(|column| column.ordinal);
        for column in columns {
            hasher.field(b"column", column.name.as_bytes());
            hasher.field(b"ordinal", &column.ordinal.to_le_bytes());
            hasher.field(b"type", column.column_type.as_bytes());
            hasher.field(b"nullable", &[u8::from(column.nullable)]);
            hasher.field(
                b"default",
                column.default_value.as_deref().unwrap_or("").as_bytes(),
            );
            hasher.field(b"extra", column.extra.as_bytes());
            hasher.field(b"generation", column.generation_expression.as_bytes());
            hasher.field(
                b"charset",
                column.character_set.as_deref().unwrap_or("").as_bytes(),
            );
            hasher.field(
                b"collation",
                column.collation.as_deref().unwrap_or("").as_bytes(),
            );
        }

        let mut indexes: Vec<&IndexMetadata> = self.indexes.iter().collect();
        indexes.sort_by(|left, right| left.name.cmp(&right.name));
        for index in indexes {
            hasher.field(b"index", index.name.as_bytes());
            hasher.field(b"unique", &[u8::from(index.unique)]);
            hasher.field(b"index_type", index.index_type.as_bytes());
            let mut index_columns: Vec<&IndexColumn> = index.columns.iter().collect();
            index_columns.sort_by_key(|column| column.sequence);
            for column in index_columns {
                hasher.field(b"index_seq", &column.sequence.to_le_bytes());
                hasher.field(
                    b"index_column",
                    column.name.as_deref().unwrap_or("").as_bytes(),
                );
                hasher.field(
                    b"index_expression",
                    column.expression.as_deref().unwrap_or("").as_bytes(),
                );
            }
        }
    }
}

/// Complete schema view for the two consumed tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaMetadata {
    pub tables: BTreeMap<TableName, TableMetadata>,
    fingerprint: SchemaFingerprint,
}

impl SchemaMetadata {
    pub fn new(tables: BTreeMap<TableName, TableMetadata>) -> Self {
        let mut hasher = FingerprintHasher::new();
        for (name, table) in &tables {
            hasher.field(b"table_name", name.as_str().as_bytes());
            table.fingerprint(&mut hasher);
        }
        let fingerprint = SchemaFingerprint(hasher.finish_hex());
        Self {
            tables,
            fingerprint,
        }
    }

    pub fn fingerprint(&self) -> &SchemaFingerprint {
        &self.fingerprint
    }

    pub fn table(&self, name: TableName) -> Option<&TableMetadata> {
        self.tables.get(&name)
    }

    pub fn domains(&self) -> Option<&TableMetadata> {
        self.table(TableName::Domains)
    }

    pub fn records(&self) -> Option<&TableMetadata> {
        self.table(TableName::Records)
    }

    pub fn has_name_reversed_column(&self) -> bool {
        self.records()
            .and_then(|table| table.column("name_reversed"))
            .is_some_and(ColumnMetadata::is_generated)
    }

    pub fn has_reversed_index(&self) -> bool {
        self.records()
            .and_then(|table| table.index("domain_id_name_reversed"))
            .is_some_and(|index| {
                let names: Vec<&str> = index
                    .columns
                    .iter()
                    .filter_map(|column| column.name.as_deref())
                    .collect();
                names.len() >= 2
                    && names[0].eq_ignore_ascii_case("domain_id")
                    && names[1].eq_ignore_ascii_case("name_reversed")
            })
    }

    /// Validates the minimum PowerDNS 5.0 gmysql shape used by the builder.
    ///
    /// The ADR 0007 reverse-name column/index is optional; the fingerprint still
    /// distinguishes the two shapes.
    pub fn validate_powerdns(&self) -> Result<(), String> {
        let domains = self
            .domains()
            .ok_or_else(|| "domains table is missing".to_string())?;
        let records = self
            .records()
            .ok_or_else(|| "records table is missing".to_string())?;

        for table in [domains, records] {
            if let Some(engine) = &table.engine {
                if !engine.eq_ignore_ascii_case("InnoDB") {
                    return Err(format!(
                        "{} uses unsupported storage engine {engine}",
                        table.name
                    ));
                }
            }
        }

        domains.require_columns(&["id", "name"])?;
        domains.require_primary_key(&["id"])?;
        records.require_columns(&[
            "id",
            "domain_id",
            "name",
            "type",
            "content",
            "ttl",
            "prio",
            "disabled",
            "auth",
        ])?;
        records.require_primary_key(&["id"])?;
        Ok(())
    }
}

/// Stable, non-cryptographic digest of the observed schema.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaFingerprint(String);

impl SchemaFingerprint {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!("invalid schema fingerprint {text:?}"));
        }
        Ok(Self(text.to_ascii_lowercase()))
    }
}

impl fmt::Display for SchemaFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// FNV-1a with 128-bit arithmetic. Used only for change detection.
struct FingerprintHasher {
    value: u128,
}

impl FingerprintHasher {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    fn new() -> Self {
        Self {
            value: Self::OFFSET,
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.value ^= u128::from(*byte);
            self.value = self.value.wrapping_mul(Self::PRIME);
        }
    }

    /// Length-prefixes each field so `["a", "bc"]` and `["ab", "c"]` differ.
    fn field(&mut self, tag: &[u8], value: &[u8]) {
        self.bytes(tag);
        self.bytes(&[0xff]);
        self.bytes(&(value.len() as u64).to_le_bytes());
        self.bytes(value);
    }

    fn finish_hex(&self) -> String {
        format!("{:032x}", self.value)
    }
}

#[cfg(feature = "sql")]
mod mysql_loader {
    use super::*;
    use mysql::prelude::Queryable;

    const COLUMN_QUERY: &str = "\
        SELECT table_name, ordinal_position, column_name, column_type, \
               is_nullable, column_default, extra, generation_expression, \
               character_set_name, collation_name \
        FROM information_schema.columns \
        WHERE table_schema = ? AND table_name IN ('domains', 'records') \
        ORDER BY table_name, ordinal_position";

    const INDEX_QUERY: &str = "\
        SELECT table_name, index_name, non_unique, seq_in_index, column_name, \
               index_type, expression \
        FROM information_schema.statistics \
        WHERE table_schema = ? AND table_name IN ('domains', 'records') \
        ORDER BY table_name, index_name, seq_in_index";

    const TABLE_QUERY: &str = "\
        SELECT table_name, engine \
        FROM information_schema.tables \
        WHERE table_schema = ? AND table_name IN ('domains', 'records')";

    /// Reads `information_schema` for the connected database.
    pub fn load_schema<Q: Queryable + ?Sized>(
        queryable: &mut Q,
        database: &str,
    ) -> crate::CdcResult<SchemaMetadata> {
        let mut tables: BTreeMap<TableName, TableMetadata> = BTreeMap::new();

        let table_rows: Vec<(String, Option<String>)> = queryable
            .exec(TABLE_QUERY, (database,))
            .map_err(|err| crate::CdcError::Backend(err.to_string()))?;
        for (table_name, engine) in table_rows {
            let Some(name) = TableName::parse(&table_name) else {
                continue;
            };
            tables.entry(name).or_insert_with(|| TableMetadata {
                name,
                engine: None,
                columns: Vec::new(),
                indexes: Vec::new(),
            });
            tables.get_mut(&name).expect("just inserted").engine = engine;
        }

        type ColumnRow = (
            String,
            u32,
            String,
            String,
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            Option<String>,
        );
        let column_rows: Vec<ColumnRow> = queryable
            .exec(COLUMN_QUERY, (database,))
            .map_err(|err| crate::CdcError::Backend(err.to_string()))?;
        for (
            table_name,
            ordinal,
            name,
            column_type,
            is_nullable,
            default_value,
            extra,
            generation_expression,
            character_set,
            collation,
        ) in column_rows
        {
            let Some(table) = TableName::parse(&table_name) else {
                continue;
            };
            let entry = tables.entry(table).or_insert_with(|| TableMetadata {
                name: table,
                engine: None,
                columns: Vec::new(),
                indexes: Vec::new(),
            });
            entry.columns.push(ColumnMetadata {
                name,
                ordinal,
                column_type,
                nullable: is_nullable.eq_ignore_ascii_case("YES"),
                default_value,
                extra,
                generation_expression,
                character_set,
                collation,
            });
        }

        type IndexRow = (
            String,
            String,
            u8,
            u32,
            Option<String>,
            String,
            Option<String>,
        );
        let index_rows: Vec<IndexRow> = queryable
            .exec(INDEX_QUERY, (database,))
            .map_err(|err| crate::CdcError::Backend(err.to_string()))?;
        for (table_name, index_name, non_unique, sequence, column_name, index_type, expression) in
            index_rows
        {
            let Some(table) = TableName::parse(&table_name) else {
                continue;
            };
            let entry = tables.entry(table).or_insert_with(|| TableMetadata {
                name: table,
                engine: None,
                columns: Vec::new(),
                indexes: Vec::new(),
            });
            let index = match entry
                .indexes
                .iter_mut()
                .find(|index| index.name == index_name)
            {
                Some(index) => index,
                None => {
                    entry.indexes.push(IndexMetadata {
                        name: index_name,
                        unique: non_unique == 0,
                        index_type,
                        columns: Vec::new(),
                    });
                    entry.indexes.last_mut().expect("just pushed")
                }
            };
            index.columns.push(IndexColumn {
                sequence,
                name: column_name,
                expression,
            });
        }

        for table in tables.values_mut() {
            table.columns.sort_by_key(|column| column.ordinal);
            table
                .indexes
                .sort_by(|left, right| left.name.cmp(&right.name));
            for index in &mut table.indexes {
                index.columns.sort_by_key(|column| column.sequence);
            }
        }

        Ok(SchemaMetadata::new(tables))
    }
}

#[cfg(feature = "sql")]
pub use mysql_loader::load_schema;

#[cfg(test)]
mod tests {
    use super::*;

    fn column(name: &str, ordinal: u32, column_type: &str) -> ColumnMetadata {
        ColumnMetadata {
            name: name.to_string(),
            ordinal,
            column_type: column_type.to_string(),
            nullable: false,
            default_value: None,
            extra: String::new(),
            generation_expression: String::new(),
            character_set: None,
            collation: None,
        }
    }

    fn index(name: &str, unique: bool, columns: &[&str]) -> IndexMetadata {
        IndexMetadata {
            name: name.to_string(),
            unique,
            index_type: "BTREE".to_string(),
            columns: columns
                .iter()
                .enumerate()
                .map(|(position, name)| IndexColumn {
                    sequence: position as u32 + 1,
                    name: Some((*name).to_string()),
                    expression: None,
                })
                .collect(),
        }
    }

    fn table(
        name: TableName,
        columns: Vec<ColumnMetadata>,
        indexes: Vec<IndexMetadata>,
    ) -> TableMetadata {
        TableMetadata {
            name,
            engine: Some("InnoDB".to_string()),
            columns,
            indexes,
        }
    }

    fn example(reverse: bool) -> SchemaMetadata {
        let mut record_columns = vec![
            column("id", 1, "bigint"),
            column("domain_id", 2, "int"),
            column("name", 3, "varchar(255)"),
            column("type", 4, "varchar(10)"),
            column("content", 5, "varchar(64000)"),
            column("ttl", 6, "int"),
            column("prio", 7, "int"),
            column("disabled", 8, "tinyint(1)"),
            column("ordername", 9, "varchar(255)"),
            column("auth", 10, "tinyint(1)"),
        ];
        let mut record_indexes = vec![
            index("PRIMARY", true, &["id"]),
            index("nametype_index", false, &["name", "type"]),
            index("domain_id", false, &["domain_id"]),
        ];
        if reverse {
            let mut generated = column("name_reversed", 11, "varchar(255)");
            generated.extra = "STORED GENERATED".to_string();
            generated.generation_expression = "reverse(`name`)".to_string();
            record_columns.push(generated);
            record_indexes.push(index(
                "domain_id_name_reversed",
                false,
                &["domain_id", "name_reversed"],
            ));
        }
        let domains = table(
            TableName::Domains,
            vec![column("id", 1, "int"), column("name", 2, "varchar(255)")],
            vec![
                index("PRIMARY", true, &["id"]),
                index("name_index", true, &["name"]),
            ],
        );
        let records = table(TableName::Records, record_columns, record_indexes);
        let mut tables = BTreeMap::new();
        tables.insert(TableName::Domains, domains);
        tables.insert(TableName::Records, records);
        SchemaMetadata::new(tables)
    }

    #[test]
    fn fingerprint_is_stable_and_shape_sensitive() {
        let first = example(false);
        let second = example(false);
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_ne!(first.fingerprint(), example(true).fingerprint());
    }

    #[test]
    fn index_order_is_not_fingerprint_significant() {
        let base = example(false);
        let mut reordered = base.clone();
        let records = reordered.tables.get_mut(&TableName::Records).unwrap();
        records.indexes.reverse();
        reordered = SchemaMetadata::new(reordered.tables);
        assert_eq!(base.fingerprint(), reordered.fingerprint());

        let mut reordered_columns = base.clone();
        let records = reordered_columns
            .tables
            .get_mut(&TableName::Records)
            .unwrap();
        records.columns.reverse();
        let reordered_columns = SchemaMetadata::new(reordered_columns.tables);
        assert_eq!(base.fingerprint(), reordered_columns.fingerprint());
    }

    #[test]
    fn column_type_and_generated_metadata_change_fingerprint() {
        let base = example(false);

        let mut changed_type = base.clone();
        changed_type
            .tables
            .get_mut(&TableName::Records)
            .unwrap()
            .columns
            .iter_mut()
            .find(|column| column.name == "content")
            .unwrap()
            .column_type = "text".to_string();
        let changed_type = SchemaMetadata::new(changed_type.tables);
        assert_ne!(base.fingerprint(), changed_type.fingerprint());

        let mut generated = base.clone();
        let records = generated.tables.get_mut(&TableName::Records).unwrap();
        let mut name_reversed = column("name_reversed", 11, "varchar(255)");
        name_reversed.extra = "VIRTUAL GENERATED".to_string();
        name_reversed.generation_expression = "reverse(`name`)".to_string();
        records.columns.push(name_reversed);
        let generated = SchemaMetadata::new(generated.tables);
        assert_ne!(base.fingerprint(), generated.fingerprint());
        assert!(!base.has_name_reversed_column());
        assert!(generated.has_name_reversed_column());
    }

    #[test]
    fn detects_adr_0007_column_and_index() {
        let with_reverse = example(true);
        assert!(with_reverse.has_name_reversed_column());
        assert!(with_reverse.has_reversed_index());
        assert!(!example(false).has_reversed_index());
        assert!(with_reverse.validate_powerdns().is_ok());
    }

    #[test]
    fn generated_columns_are_not_base_columns() {
        let schema = example(true);
        let records = schema.records().unwrap();
        assert!(records
            .generated_columns()
            .any(|column| column.name == "name_reversed"));
        assert!(!records
            .base_columns()
            .any(|column| column.name == "name_reversed"));
        assert_eq!(records.primary_key_columns(), vec!["id".to_string()]);
    }

    #[test]
    fn rejects_missing_required_columns_and_non_innodb() {
        let mut schema = example(false);
        schema
            .tables
            .get_mut(&TableName::Records)
            .unwrap()
            .columns
            .retain(|column| column.name != "auth");
        let schema = SchemaMetadata::new(schema.tables);
        assert!(schema.validate_powerdns().unwrap_err().contains("auth"));

        let mut schema = example(false);
        schema.tables.get_mut(&TableName::Records).unwrap().engine = Some("MyISAM".to_string());
        let schema = SchemaMetadata::new(schema.tables);
        assert!(schema.validate_powerdns().unwrap_err().contains("MyISAM"));
    }

    #[test]
    fn fingerprint_roundtrip() {
        let fingerprint = example(false).fingerprint().clone();
        let parsed = SchemaFingerprint::parse(fingerprint.as_str()).unwrap();
        assert_eq!(fingerprint, parsed);
        assert!(SchemaFingerprint::parse("not-a-fingerprint").is_err());
    }
}

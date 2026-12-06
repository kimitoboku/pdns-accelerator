//! Shared fixtures for unit tests only.

use std::collections::BTreeMap;

use crate::row::StoredDomain;
use crate::row::StoredRecord;
use crate::schema::{
    ColumnMetadata, IndexColumn, IndexMetadata, SchemaMetadata, TableMetadata, TableName,
};

pub fn schema(with_reverse: bool) -> SchemaMetadata {
    let domain_columns = [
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
    let mut record_indexes = vec![
        primary_key(),
        index("nametype_index", false, &["name", "type"]),
        index("domain_id", false, &["domain_id"]),
    ];
    if with_reverse {
        record_columns.push(column("name_reversed", 11, true));
        record_indexes.push(index(
            "domain_id_name_reversed",
            false,
            &["domain_id", "name_reversed"],
        ));
    }

    let mut tables = BTreeMap::new();
    tables.insert(
        TableName::Domains,
        TableMetadata {
            name: TableName::Domains,
            engine: Some("InnoDB".to_string()),
            columns: domain_columns.into_iter().collect(),
            indexes: vec![primary_key()],
        },
    );
    tables.insert(
        TableName::Records,
        TableMetadata {
            name: TableName::Records,
            engine: Some("InnoDB".to_string()),
            columns: record_columns,
            indexes: record_indexes,
        },
    );
    SchemaMetadata::new(tables)
}

pub fn domain(id: i64, name: &str) -> StoredDomain {
    StoredDomain {
        id,
        name: name.to_string(),
    }
}

pub fn soa(id: i64, domain_id: i64) -> StoredRecord {
    record(
        id,
        domain_id,
        "example.com",
        Some("SOA"),
        "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
    )
}

pub fn record(
    id: i64,
    domain_id: i64,
    name: &str,
    rtype: Option<&str>,
    content: &str,
) -> StoredRecord {
    StoredRecord {
        id,
        domain_id: Some(domain_id),
        name: Some(name.to_string()),
        rtype: rtype.map(str::to_string),
        content: Some(content.to_string()),
        ttl: Some(3600),
        prio: Some(0),
        disabled: Some(0),
        auth: Some(1),
    }
}

pub fn signed_records(domain_id: i64) -> Vec<StoredRecord> {
    vec![
        record(
            1,
            domain_id,
            "signed.example",
            Some("SOA"),
            "ns1.signed.example. hostmaster.signed.example. 1 7200 3600 1209600 300",
        ),
        record(
            2,
            domain_id,
            "signed.example",
            Some("NS"),
            "ns1.signed.example.",
        ),
        record(
            3,
            domain_id,
            "signed.example",
            Some("DNSKEY"),
            "257 3 13 AwEAAQ==",
        ),
        record(
            4,
            domain_id,
            "signed.example",
            Some("RRSIG"),
            "SOA 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA",
        ),
        record(
            5,
            domain_id,
            "signed.example",
            Some("NSEC"),
            "www.signed.example. SOA NS DNSKEY RRSIG NSEC",
        ),
        record(6, domain_id, "www.signed.example", Some("A"), "192.0.2.80"),
    ]
}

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

fn primary_key() -> IndexMetadata {
    index("PRIMARY", true, &["id"])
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

# Handler API / Poweradmin / MySQL architecture

This page collects the deployment and data-flow diagrams used for the blog
explanation. It describes the implemented compose stack and the Handler API
mode; the SQL reference adapter is comparison-only and is not a production
fallback.

## 1. Overall deployment

```mermaid
flowchart LR
    subgraph Clients["Clients"]
        DNS["DNS client<br/>UDP / TCP"]
        Admin["Operator<br/>browser"]
    end

    subgraph Main["Main stack"]
        PDNS["PowerDNS 5.0.10<br/>gmysql backend<br/>DNS :5354 / API :8081"]
        PA["Poweradmin 4.5.1<br/>Web UI :8080"]
        MYSQL_MAIN[("MySQL 8.4.13<br/>pdns-mysql :3306<br/>DB: pdns / poweradmin / pdns_test")]
        REF["auth-server SQL reference<br/>--mysql-url :5355<br/>comparison/test only"]
    end

    subgraph Handler["Handler profile"]
        AUTH["auth-server<br/>Handler API mode<br/>--handler-socket :5356"]
        SOCK["UDS volume<br/>pdns-handler-socket<br/>/run/pdns/handler.sock"]
        MYSQL_H[("MySQL 8.4.13<br/>pdns-mysql-handler")]
        PLUGIN["C++ pdns_handler plugin<br/>runs inside mysqld<br/>worker THDs / snapshot"]
        HDB[("InnoDB<br/>DB: pdns<br/>domains / records")]
    end

    DNS --> PDNS
    DNS --> AUTH
    DNS -.-> REF

    Admin --> PA
    PA -->|"SQL<br/>poweradmin DB + pdns DB"| MYSQL_MAIN
    PA -->|"PowerDNS REST API<br/>API key"| PDNS

    PDNS -->|"gmysql SQL"| MYSQL_MAIN
    REF -->|"SQL reference adapter"| MYSQL_MAIN

    AUTH -->|"handler-protocol over UDS<br/>RESOLVE_CONTEXT"| SOCK
    SOCK --> PLUGIN
    MYSQL_H --- PLUGIN
    PLUGIN -->|"candidate index seeks<br/>consistent snapshot"| HDB
```

The main MySQL instance and the handler MySQL instance are separate. Poweradmin
manages the main MySQL `pdns` database; it does not share the handler database
inside `pdns-mysql-handler`.

## 2. Handler API request flow

```mermaid
sequenceDiagram
    autonumber
    participant C as DNS client
    participant T as auth-server<br/>auth-transport
    participant E as auth-engine
    participant H as handler-client
    participant P as C++ pdns_handler<br/>inside mysqld
    participant DB as InnoDB<br/>domains / records

    C->>T: DNS query<br/>UDP / TCP
    T->>E: QueryContext
    E->>H: resolve_context
    H->>P: RESOLVE_CONTEXT over UDS<br/>bounded frame / deadline
    P->>P: enqueue to worker queue

    P->>DB: BEGIN<br/>REPEATABLE READ<br/>WITH CONSISTENT SNAPSHOT
    P->>DB: zone candidate seek<br/>domains.name_index

    alt no matching zone
        P-->>H: NOT_AUTHORITATIVE
        H-->>E: NotAuthoritative
        E-->>T: REFUSED
    else authoritative zone
        P->>DB: record candidate seek<br/>records.nametype_index
        P->>DB: optional glue / DNSSEC / descendant check
        DB-->>P: bounded rows
        P->>DB: COMMIT<br/>release MDL
        P-->>H: OK + ResolutionContext
        H-->>E: facts
        E-->>T: response plan
    end

    T-->>C: DNS response
```

Handler API is not an HTTP API: it is the bounded `handler-protocol` RPC over
a persistent Unix-domain socket between the Rust `auth-server` and the C++
MySQL plugin. The protocol has `HELLO`, `PING`, and `RESOLVE_CONTEXT` opcodes
with request/response bounds. The C++ side owns one THD per worker and reads
`domains` and `records` from a consistent snapshot before returning a bounded
response.

## 3. MySQL tables and indexes

```mermaid
erDiagram
    domains ||--o{ records : "domain_id"

    domains {
        INT id PK
        VARCHAR name "UNIQUE name_index"
        VARCHAR type "NATIVE etc."
    }

    records {
        BIGINT id PK
        INT domain_id FK
        VARCHAR name
        VARCHAR type
        VARCHAR content
        INT ttl
        INT prio
        TINYINT disabled
        TINYINT auth
        VARCHAR name_reversed "GENERATED / STORED<br/>handler reverse-name key"
    }
```

Main indexes:

- `domains.name_index` — zone candidate lookup
- `records.nametype_index` — `(name, type)` candidate lookup
- `records.domain_id` — compatibility fallback
- `records.domain_id_name_reversed` — descendant/ENT check with ADR 0007

The handler database keeps the PowerDNS gmysql schema plus ADR 0007's generated
`name_reversed` column and `domain_id_name_reversed` index. PowerDNS itself
continues to use the same tables without depending on the generated column.

# Docker test environment

Full local stack for comparing the Rust data plane with PowerDNS and exercising
Poweradmin against the same MySQL data. A separate `handler` profile runs the
C++ MySQL handler adapter on pinned MySQL 8.4.13.

```text
                +-----------------+
   :5353/udp,tcp| pdns-accelerator|  SQL reference adapter
                +--------+--------+
                         |
   :5354/udp,tcp +-------v--------+      +-------------+
        +-------->   PowerDNS     +----->|    MySQL    |<---- Poweradmin :8080
        |        |  5.0.10        |      |   8.4       |
        |        +-------+--------+      +-------------+
        |                | API :8081 (internal)
        |                v
        |          Poweradmin API client
```

## Start

```sh
make stack-up        # SQL reference comparison stack
make handler-up      # MySQL 8.4.13 + C++ handler + handler-backed auth server
make test-handler    # C++ golden/ASan, live differential, snapshot/fault/P4 metrics
make bench           # local P4 DNS smoke measurement (not a baseline)
make large-zone      # load large.example.com into both MySQL containers
make bench-large     # 100% unique-NXDOMAIN smoke against large.example.com
make profile-pdns    # MySQL SQL statement counters for PowerDNS
make bench-matrix    # quick label-depth/DO/qname/rate matrix
make soak            # chunked soak harness; not a 72h result by itself
make fuzz-seeds      # regenerate handler-protocol fuzz seeds
make fuzz-check      # compile the fuzz crate
```

Wait for MySQL to become healthy. The first start initializes the PowerDNS
schema, the `pdns` fixture zone, the `poweradmin` database, and `pdns_test`.
The handler image bakes the same schema/seed and installs the `pdns_handler`
plugin at initialization. The P4 reverse-name suffix index is applied by
`deploy/mysql/init/03-p4-name-reversed.sql` on new volumes.

## Endpoints

| Service | Host endpoint | Credentials |
|---|---|---|
| pdns-accelerator DNS | `127.0.0.1:5355` UDP/TCP | none |
| pdns-accelerator handler DNS | `127.0.0.1:5356` UDP/TCP | none (`handler` profile) |
| PowerDNS DNS | `127.0.0.1:5354` UDP/TCP | none |
| Poweradmin | http://127.0.0.1:8080 | `admin` / `admin-password` |
| MySQL | `127.0.0.1:3306` | root/`test`, pdns/`pdns-password`, poweradmin/`poweradmin-password`, accelerator/`accelerator-password` |
| MySQL handler UDS | volume `pdns-handler-socket` | internal `/run/pdns/handler.sock` |
| PowerDNS API | internal `powerdns:8081` | `X-API-Key: pdns-api-key-change-me` |

All credentials and host ports can be overridden with environment variables
(see `docker-compose.yml`). The accelerator default host port is 5355 to avoid
macOS mDNS on 5353. This is a test environment: do not expose it.

## Compare

```sh
dig @127.0.0.1 -p 5355 www.example.com A
dig @127.0.0.1 -p 5354 www.example.com A

dig @127.0.0.1 -p 5355 foo.wild.example.com A
dig @127.0.0.1 -p 5355 www.child.example.com A
dig @127.0.0.1 -p 5355 host.dname.example.com A
```

`pdns-accelerator` runs `auth-server --mysql-url ... --features sql`. The SQL
adapter is a comparison/reference path, not a production fallback.

The P7 CDC serving mode is opt-in and experimental. Build the image with
`AUTH_FEATURES=cdc` (for example
`AUTH_FEATURES=cdc docker compose -f deploy/docker-compose.yml build pdns-accelerator`),
then run it with `--cdc-url ... --cdc-mysqlbinlog ... --cdc-status-file ...`.
The compose file does not include a `mysqlbinlog` sidecar; `tools/test-binlog.sh`
shows the disposable test wiring. See `docs/p7-cdc.md`.
`pdns-accelerator-handler` runs `auth-server --handler-socket
/run/pdns/handler.sock` against the C++ adapter with the P4 candidate-name and
reverse-name suffix-index read path. Set `PDNS_HANDLER_STATS_INTERVAL=N` before
`make handler-up` to emit aggregate adapter metrics every N resolved requests.

## Logs and lifecycle

```sh
docker compose -f deploy/docker-compose.yml logs -f pdns-accelerator
docker compose -f deploy/docker-compose.yml --profile handler logs -f pdns-accelerator-handler
docker compose -f deploy/docker-compose.yml logs -f powerdns
docker compose -f deploy/docker-compose.yml logs -f poweradmin
docker compose -f deploy/docker-compose.yml ps

make stack-down      # stop, keep the MySQL volume
make stack-reset     # stop and delete the MySQL volume (re-runs init scripts)
make handler-down    # stop the handler profile
make handler-reset   # remove handler containers and volumes
```

`mysql-up` starts only MySQL for `make test-sql`. `stack-up` starts the SQL
comparison stack. `handler-up` starts the handler profile. `make test-handler`
uses a dedicated `pdns-handler-socket` volume and resets the handler MySQL
volume unless `P3_KEEP_HANDLER_DATA=1`. `make large-zone` requires both
`pdns-mysql` and `pdns-mysql-handler`; it replaces the `large.example.com`
fixture by default. `make bench-large` and `make profile-pdns` are smoke
measurements, not production baselines.

Existing MySQL volumes need the ADR 0007 migration once:

```sh
docker exec -i pdns-mysql mysql -uroot -ptest pdns \
  < deploy/mysql/init/03-p4-name-reversed.sql
docker exec -i pdns-mysql-handler mysql -uroot -ptest pdns \
  < deploy/mysql/init/03-p4-name-reversed.sql
```

`make stack-reset` and `make handler-reset` recreate the volumes and apply it
automatically.

## Notes and current differences

- Poweradmin uses SQL backend mode and the PowerDNS HTTP API for API-backed
  features. Both URLs are on the compose network.
- The fixture zone has no explicit ENT rows; `deep.ent.example.com` exercises
  the SQL adapter and P4 handler descendant checks through the reverse-name
  suffix index. Rectified production zones should still carry explicit
  `type = NULL` ENT rows.
- PowerDNS 5.0.10 may differ from the Rust engine on DNAME descendants and a
  few edge cases. Those differences are exactly what the differential harness
  is meant to surface; they are not hidden by the compose seed.
- `pdns-accelerator` uses the SQL reference adapter by default.
  `pdns-accelerator-handler` (handler profile) uses the C++ MySQL handler
  adapter over a dedicated UDS volume.

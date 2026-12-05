# P0 MySQL handler plugin spike

Status: historical. The dynamic-plugin build/load gate passed on MySQL 8.4.13, but the standalone P0 probe code and `make p0-spike` target were removed after the P3 adapter superseded them. The current P3/P4/P5 evidence is in the P3/P4 profiling records and ADRs 0005/0006/0007/0008.

This record covers the P0 question: can the future MySQL handler adapter be
built as a dynamic MySQL plugin and reach the internal APIs the design depends
on? It does not implement the adapter, and it does not prove cursor/MDL
lifecycle or snapshot behavior under load. Those were P3 work and are covered by
ADR 0005 and `docs/profiling/p3-cpp-handler-adapter.md`.

## Environment

- MySQL server: `8.4.13` (`mysql:8.4.13`, official Community image)
- Source: `https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.13.tar.gz`
- Source SHA-256:
  `f6ddc7f7fb6462bab8b533b13c06af3fff57fa9ca12259b81ab13cd9930b9d58`
- Image digest observed: `mysql@sha256:dda33f32f0a2dce4cdbf3ffc3ea4db2a99d8f3fa4f22ad41986995f5b9fa46e5`
- Builder base: Oracle Linux 9.9, `aarch64`, GCC 11.5.0, CMake 3.31.8
- Host: macOS arm64, Docker 28.5.1

The plugin was compiled from the 8.4.13 source tarball and loaded into the
official 8.4.13 server image, not into a locally built server.

## Probe

The removed `mysql-plugin/p0/` probe was a `MYSQL_DAEMON_PLUGIN` named `pdns_p0_probe`. It included
`sql/sql_class.h`, `sql/handler.h`, `sql/mdl.h`, and `sql/transaction.h`.

On init it:

- takes the addresses of `handler::ha_index_read_map`,
  `handler::ha_index_next_same`, `trans_begin`,
  `ha_start_consistent_snapshot`, and `MDL_request::init_with_source`;
- calls `MDL_request::init_with_source` for `pdns.records` and reports the
  encoded MDL key length;
- reports `sizeof(THD)`, `sizeof(handler)`, and `sizeof(MDL_request)`.

If any function pointer is null, plugin init fails. The `volatile` function
pointers keep the references live so the loader must resolve them.

## Reproduction

This is a historical record. The probe code and `make p0-spike` target no
longer exist; do not run this as a current build step. The current handler
adapter is built by `make test-handler` from `mysql-plugin/adapter/Dockerfile`
against the pinned 8.4.13 source.

## Evidence

All required symbols are exported by the official `/usr/sbin/mysqld`:

```text
T trans_begin(THD*, unsigned int)
T ha_start_consistent_snapshot(THD*)
T MDL_request::init_with_source(MDL_key::enum_mdl_namespace, char const*, char const*, enum_mdl_type, enum_mdl_duration, char const*, unsigned int)
T handler::ha_index_read_map(unsigned char*, unsigned char const*, unsigned long, ha_rkey_function)
T handler::ha_index_next_same(unsigned char*, unsigned char const*, unsigned int)
```

`INSTALL PLUGIN` loaded the shared module:

```text
PLUGIN_NAME     PLUGIN_STATUS   PLUGIN_TYPE
pdns_p0_probe   ACTIVE          DAEMON
```

Probe output:

```text
pdns-p0-probe: MySQL 8.4.13 sizeof(THD)=13784 sizeof(handler)=648 sizeof(MDL_request)=448 mdl_key_len=14
```

The MDL key call executed at runtime (`mdl_key_len=14`) and the plugin
reinstalled cleanly after `UNINSTALL PLUGIN`.

## Findings

- A dynamic MySQL plugin built against the 8.4.13 source tree loads into the
  official 8.4.13 server; a built-in module is not required just to reach these
  APIs.
- `THD`, `handler`, `MDL_request`, `trans_begin`,
  `ha_start_consistent_snapshot`, `ha_index_read_map`, and
  `ha_index_next_same` are available to the plugin at compile and load time.
- The plugin is a DAEMON plugin, so this proves the plugin boundary is usable,
  not that a production handler worker lifecycle is already safe.

## P3 follow-up

- Opening `TABLE` objects and driving `ha_index_read_map` /
  `ha_index_next_same` cursors from a worker-owned `THD`: implemented in P3.
- Correct MDL, transaction, table lock, and cursor release on every error path:
  implemented and covered by the P3 fault suite.
- A single consistent read view across `domains` and `records`: implemented and
  proven by the concurrent-update snapshot test.
- Concurrent update, DDL, shutdown, timeout, queue saturation, and restart
  behavior: covered by `make test-handler`.
- Production build-flag/ABI pinning for the exact server package: still a
  residual risk and a reason to keep the MySQL pin coupled to `versions.lock`.

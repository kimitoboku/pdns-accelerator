# MySQL handler adapter (`pdns_handler`)

Status: experimental. P3/P4 and the P5 presigned-DNSSEC serving path are
implemented. The adapter is a MySQL DAEMON plugin built from the pinned MySQL
8.4.13 source tree and loaded into `mysqld`; it uses MySQL internal headers.

## Legal status (M3 blocking)

The plugin is original adapter code, but it is compiled and linked inside the
MySQL 8.4.13 source tree. Distribution of `pdns_handler.so` or a handler image
is therefore subject to a pending legal/license review.

Until that review signs off:

- do not publish a plugin binary or handler image to a registry or release;
- do not attach plugin artifacts to GitHub releases;
- build locally for evaluation only, and keep the experimental label.

## Build and test

From the repository root:

```sh
make handler-up     # build the pinned MySQL 8.4.13 image + adapter, start the stack
make test-handler   # C++ golden/ASan, live differential, fault, suffix-index checks
make handler-down
```

The interactive details, fault coverage, and metric environment variables are
in `AGENTS.md` and `docs/profiling/p3-cpp-handler-adapter.md`.

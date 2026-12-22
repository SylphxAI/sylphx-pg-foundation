# sylphx-pg-foundation
sylphx-pg — platform-neutral PostgreSQL AST and Wire v3 primitives

Apache-2.0 Rust workspace extracted from Sylphx Migrate f8b63d1.
`sylphx-sql` parses SQL into a PostgreSQL AST with diagnostics from
`sylphx-pg-error`. `sylphx-pgwire` provides V3 framing and replication codecs;
disable default features to omit TLS. No migration policy, server or CLI required.

Run `cargo test --workspace --locked` with Rust 1.91 or later.

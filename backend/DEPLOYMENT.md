# Render deployment

Use the repository's `render.yaml` as a Render Blueprint. It configures the
Rust `control-plane` workspace binary from the repository root, builds it with
the pinned toolchain, starts `./target/release/control-plane`, and checks
`/api/v1/health`.

Configure `ALLOWED_ORIGINS` explicitly in Render for the browser origins that
are permitted to call the public API. Do not enable broad wildcard CORS for a
browser extension. `DB_ENABLED` must remain `false`: the Rust baseline has
stateless assessment and 503 storage routes, but no implemented persistent
Postgres store.

`ADMIN_ENABLED` remains `false` unless the operator separately configures all
required loopback/origin and JWT settings. Cloudflare Access JWT validation is
not implemented.

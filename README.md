# tunzip

Standalone blind-edge tunnel client and MCP server for [tun.zip](https://tun.zip).

Private keys never leave your machine and TLS terminates locally over an `iroh` QUIC tunnel to a blind SNI-passthrough edge.

## Workspace Layout

- `crates/share-proto` — Vendored wire contract (`theuth/share/1`, additive-only v1).
- `crates/tunzip-core` — Frozen service contract (`TunzipService`), YAML config, in-memory `MockService` (behind feature `mock`), and blind-edge engine.
- `crates/tunzip-mcp` — `rmcp` MCP server over stdio and loopback Streamable HTTP.
- `crates/tunzip` — `tunzip` CLI binary.

## Documentation

- [Architecture Plan](docs/ARCHITECTURE-PLAN.md)
- [Frozen Contract & Lane Ownership](docs/CONTRACT.md)

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

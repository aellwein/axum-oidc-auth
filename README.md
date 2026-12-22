# axum-oidc-auth

OpenID Connect for [Axum](https://github.com/tokio-rs/axum): bearer token validation and browser
login with PKCE. This repository is a Cargo workspace. Every crate lives in its own folder under
`crates/`, has its own README and changelog, and is released on its own.

| Crate                                       | What it is                                                | Docs                                                      |
|---------------------------------------------|-----------------------------------------------------------|-----------------------------------------------------------|
| [`axum-oidc-auth`](crates/axum-oidc-auth)   | The tower layers for bearer tokens and the browser login  | [crates.io](https://crates.io/crates/axum-oidc-auth), [docs.rs](https://docs.rs/axum-oidc-auth) |

Start with the [README of the crate](crates/axum-oidc-auth/README.md).

## Working in the workspace

```bash
cargo test --all-features   # every crate, with all features
cargo test                  # every crate, with the default features
```

Design notes for larger changes are in [docs/design](docs/design).

See [CONTRIBUTING.md](CONTRIBUTING.md). Security problems are reported privately, see
[SECURITY.md](SECURITY.md).

## License

Apache-2.0, see [LICENSE](LICENSE).

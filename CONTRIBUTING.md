# Contributing

Thank you for your interest in axum-oidc-auth. This page describes how to propose a change.

## Reporting bugs and requesting features

Open an issue on GitHub. Include the crate version, the identity provider you use (for example Keycloak or Entra ID), the features you enable and the smallest configuration that shows the problem. Remove secrets such as client secrets, session secrets and tokens before you post anything.

For security problems, do not open a public issue. Follow [SECURITY.md](SECURITY.md) and report them privately instead.

## Requirements for a change

- **Format the code.** Run `cargo fmt --all` before you push.
- **Keep clippy clean.** Run `cargo clippy --all-targets --all-features -- -D warnings` and fix every warning. The project keeps zero warnings.
- **Do not panic.** The workspace lints deny `unwrap`, `expect`, `panic!`, indexing and unchecked arithmetic in the library code, because it handles input from the network and from cookies. Return an error, or use `get`, `checked_*` and `saturating_*`. Tests are exempt.
- **Keep the tests passing.** Run `cargo test --all-features` and `cargo test`. The second command checks that the crate works without the optional `login` feature. CI runs the same checks on every push.
- **Run the tests of the Redis store against a Valkey.** They need a server and skip without one. Start one in a container (the same pinned image as in CI), and point the tests at it: `docker run -d --rm -p 127.0.0.1:6379:6379 valkey/valkey:9.2.2@sha256:4f4df4329a2987d49cc51196136f523cbba2f8bd331cca23a7d85ca058e2d28d`, then `REDIS_URL=redis://127.0.0.1:6379 REQUIRE_REDIS=1 cargo test -p axum-oidc-auth-redis`. With `REQUIRE_REDIS=1` a missing server fails the tests, as it does in CI (`integration.yml`). Stop the container when you are done.
- **Run the tests of the PostgreSQL store against a PostgreSQL.** Start one without a password on the loopback interface, `docker run -d --rm -p 127.0.0.1:5432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5`, then `POSTGRES_URL=postgres://postgres@127.0.0.1:5432/postgres REQUIRE_POSTGRES=1 cargo test -p axum-oidc-auth-postgres`. The tests make tables of their own and drop them.
- **Document the code.** Every public item needs a doc comment. The crate enforces this with `#![warn(missing_docs)]`, and CI fails on warnings. When a change affects what an item does, its defaults, its errors or its security properties, update the doc comments in the same pull request, so the documentation on docs.rs stays true. Say why, not only what: a reader should be able to use the item without reading its source. Examples in doc comments are compiled and run by `cargo test`, so keep them working. Check the result with `RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps`, and again without `--all-features`. Items of the optional `login` module do not exist without the feature, so write their names as code instead of linking to them from the crate docs.
- **Add tests for behavior changes.** Write them in the `tests/` folder of the crate, not in the source files. The mock identity provider in `crates/axum-oidc-auth/tests/common/mod.rs` serves a discovery document, a JWKS and a token endpoint, and it generates its own signing keys. Use it, and extend it when a test needs another behavior.
- **Test the refusals.** This crate decides who gets in. For every check that refuses a request or a token, add a test that fails when the check is removed. Break the check on purpose once to see that the test notices.
- **Keep secrets out of the tests.** Generate keys, secrets and nonces when the test runs. Do not commit private keys. Static analysis flags hard-coded key material and cleartext URLs in test code too, so build deliberate cleartext URLs at run time.
- **Accept compatible versions of dependencies.** Write them as `major.minor.patch`, without `=`, in `[workspace.dependencies]` of the root `Cargo.toml`, and take them over in a crate with `name.workspace = true`. An exact requirement in a library keeps applications from updating. Raise a version only when the code needs the newer one. Only the crates of this workspace require each other exactly. CI builds with the newest compatible versions, and Renovate changes a version here only when a release is not compatible with it.
- **Pin GitHub Actions by commit.** Use the full commit SHA with the version as a trailing comment, for example `uses: owner/action@<sha> # v1.2.3`. Do not use a tag or a branch.
- **Keep the minimum Rust version.** `rust-version` in `Cargo.toml` is the oldest supported compiler. Do not use newer language features without raising it in the same pull request.
- **Keep the scope small.** One pull request should contain one logical change.
- **Describe the change.** Write commit messages as `scope: description`, for example `jwks: reject keys that are not meant for signatures`. The scope is the module or area that changes. Explain why in the body when the diff does not make it obvious.
- **Update the docs.** If a change affects the configuration or the public API, update the README and the pages in the `docs/` folder in the same pull request, together with the documentation comments described above.
- **Note the change in the changelog.** Add an entry to the `CHANGELOG.md` of the crate, for example [CHANGELOG.md](crates/axum-oidc-auth/CHANGELOG.md), when the change is visible to users. Mark a change that can break existing users, and say what they have to do.

## Coverage

CI measures coverage with `cargo-llvm-cov` and uploads it to Codecov. To see it locally, install `cargo-llvm-cov` and run:

```sh
cargo llvm-cov --all-features
```

Doctests are not part of the report. New code should come with tests that cover its branches, in particular the error paths.

## Pull requests

1. Create a branch from `main`.
2. Make the change, with tests and documentation where needed.
3. Open a pull request against `main` and describe what changed and why. If it has more than one commit, list them.
4. All checks must pass before it is merged: `build` (format, clippy, tests and documentation), `coverage`, the Codecov statuses and CodeQL.

## Releasing

Releases are made by the maintainers. A release is a version tag, and the [release workflow](.github/workflows/release.yml) does the rest.

1. Open a pull request that sets `version` in the `Cargo.toml` of every crate in `crates/` (all crates have the same version, and `axum-oidc-auth` is pinned to it in the `[workspace.dependencies]` of the root `Cargo.toml`) and adds the entry `## <version> - <date>` to the `CHANGELOG.md` of every crate, with the date of the release. Merge it.
2. Create a signed, annotated tag on the merge commit on `main`, named exactly like the version, for example `git tag -s 0.1.0 -m "0.1.0"`, and push it.
3. The workflow refuses the release unless the tag is SemVer, matches the version and the changelog of every crate, is on `main`, and has a signature that GitHub verifies. It also refuses it if the list `CRATES` at the top of `release.yml` is not the list of the crates in the workspace, so add a new crate there, after the crates it depends on. Then it runs the checks (the stores against a Valkey and a PostgreSQL), signs the crates, publishes them to crates.io in the order of the list and creates a **draft** GitHub release. The draft has the crates, their GPG and Sigstore signatures, the SLSA provenance (one subject for each crate) and the notes from the changelogs, one part for each crate.
4. Check the draft and publish it.

The workflow needs the repository secrets `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE`. There is no token for crates.io: each crate there names `release.yml` and the `crates-io` environment as its trusted publisher, and the publishing job gets a token for its run alone. A manual approval can be required in that environment. A new crate has to be published by hand the first time, and given its trusted publisher then.

A version on crates.io cannot be deleted, only yanked, so check the pull request of step 1 carefully. If a job after the publication fails, or the publication stops after the first crate, run the workflow again: publishing skips every crate whose version is already on crates.io.

## Licensing

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), as section 5 of that license provides.

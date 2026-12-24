# Provider examples

How to point a host at some common providers. The provider URL is the issuer. For the browser
login, the same `provider(..)` is used and the client goes into `login(|l| ..)`, see
[Browser login](login.md). Add `bearer(|b| b.audience(..))` for the bearer layer.

<details>
<summary><b>Auth0</b></summary>

```rust
let host = Host::builder("api.example")
    .provider(format!("https://{domain}.auth0.com"))
    .discovery_url(format!("https://{domain}.auth0.com/.well-known/openid-configuration"))
    .bearer(|b| b.audience("my-api"));
```
</details>

<details>
<summary><b>Keycloak</b></summary>

```rust
let host = Host::builder("api.example")
    .provider(format!("{base_url}/realms/{realm}"))
    .discovery_url(format!("{base_url}/realms/{realm}/.well-known/openid-configuration"))
    .bearer(|b| b.audience("my-api"));
```
</details>

<details>
<summary><b>Google</b></summary>

```rust
let host = Host::builder("api.example")
    .provider("https://accounts.google.com")
    .discovery_url("https://accounts.google.com/.well-known/openid-configuration")
    .bearer(|b| b.audience("my-client-id.apps.googleusercontent.com"));
```
</details>

The discovery URL is the default (`<provider>/.well-known/openid-configuration`) in all three, so
`discovery_default()` does the same.

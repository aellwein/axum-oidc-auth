# Provider examples

How to point the bearer token layer at some common providers. For the browser login, the issuer
URL is the first argument of `LoginConfig::new`, see [Browser login](login.md).

<details>
<summary><b>Auth0</b></summary>

```rust
impl AuthenticationConfigProvider for Auth0Config {
    fn get_provider_url(&self) -> String {
        format!("https://{}.auth0.com", self.domain)
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        Some(format!("https://{}.auth0.com/.well-known/openid-configuration", self.domain))
    }
}
```
</details>

<details>
<summary><b>Keycloak</b></summary>

```rust
impl AuthenticationConfigProvider for KeycloakConfig {
    fn get_provider_url(&self) -> String {
        format!("{}/realms/{}", self.base_url, self.realm)
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        Some(format!("{}/realms/{}/.well-known/openid-configuration", 
                    self.base_url, self.realm))
    }
}
```
</details>

<details>
<summary><b>Google</b></summary>

```rust
impl AuthenticationConfigProvider for GoogleConfig {
    fn get_provider_url(&self) -> String {
        "https://accounts.google.com".to_string()
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        Some("https://accounts.google.com/.well-known/openid-configuration".to_string())
    }
}
```
</details>

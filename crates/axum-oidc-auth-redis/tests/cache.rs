//! `RedisCache` against a real Valkey: the contract of the `Cache` trait, the keys it writes, and
//! two layers that share it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![allow(dead_code)]

#[path = "../../axum-oidc-auth/tests/common/mod.rs"]
mod common;
mod support;

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum_core::{
    body::Body,
    extract::Request,
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{
    AuthenticationConfigProvider, Cache, Claims, OidcAuthenticationLayer, OidcAuthenticationService,
};
use axum_oidc_auth_redis::RedisCache;
use common::{CLIENT_ID, Idp};
use http::{StatusCode, header};
use redis::{AsyncCommands, aio::ConnectionManager};
use tower::{Layer, Service, service_fn};

const LONG: Duration = Duration::from_secs(3600);

async fn cache(name: &str) -> Option<(RedisCache, ConnectionManager, String)> {
    let manager = support::manager().await?;
    let prefix = support::unique_prefix(name);
    Some((
        RedisCache::new(manager.clone()).with_prefix(prefix.clone()),
        manager,
        prefix,
    ))
}

#[tokio::test]
async fn it_stores_and_returns_a_value() {
    let Some((cache, _, _)) = cache("store").await else {
        return;
    };

    cache.set("a", "1".to_string(), LONG).await;

    assert_eq!(cache.get("a").await, Some("1".to_string()));
    assert_eq!(cache.get("missing").await, None);
}

#[tokio::test]
async fn it_keeps_any_text_as_it_is() {
    let Some((cache, _, _)) = cache("text").await else {
        return;
    };
    let value = format!(r#"{{"sub":"ü ✓","pad":"{}"}}"#, "x".repeat(100_000));

    cache.set("a", value.clone(), LONG).await;

    assert_eq!(cache.get("a").await, Some(value));
}

#[tokio::test]
async fn setting_a_key_again_replaces_the_value() {
    let Some((cache, _, _)) = cache("replace").await else {
        return;
    };

    cache.set("a", "1".to_string(), LONG).await;
    cache.set("a", "2".to_string(), LONG).await;

    assert_eq!(cache.get("a").await, Some("2".to_string()));
}

#[tokio::test]
async fn an_entry_is_not_returned_after_its_lifetime() {
    let Some((cache, _, _)) = cache("expiry").await else {
        return;
    };

    cache
        .set("a", "1".to_string(), Duration::from_millis(150))
        .await;
    assert_eq!(cache.get("a").await, Some("1".to_string()));
    tokio::time::sleep(Duration::from_millis(400)).await;

    assert_eq!(cache.get("a").await, None);
}

#[tokio::test]
async fn an_entry_without_lifetime_is_never_returned() {
    let Some((cache, _, _)) = cache("zero").await else {
        return;
    };

    cache.set("a", "1".to_string(), Duration::ZERO).await;

    assert_eq!(cache.get("a").await, None);
}

#[tokio::test]
async fn a_lifetime_that_does_not_fit_is_cut() {
    let Some((cache, _, _)) = cache("max").await else {
        return;
    };

    cache.set("a", "1".to_string(), Duration::MAX).await;

    assert_eq!(cache.get("a").await, Some("1".to_string()));
}

#[tokio::test]
async fn set_if_absent_keeps_a_live_entry() {
    let Some((cache, _, _)) = cache("absent").await else {
        return;
    };

    assert!(cache.set_if_absent("a", "1".to_string(), LONG).await);
    assert!(!cache.set_if_absent("a", "2".to_string(), LONG).await);

    assert_eq!(cache.get("a").await, Some("1".to_string()));
}

#[tokio::test]
async fn set_if_absent_sets_again_after_the_lifetime() {
    let Some((cache, _, _)) = cache("absent-expiry").await else {
        return;
    };

    assert!(
        cache
            .set_if_absent("a", "1".to_string(), Duration::from_millis(150))
            .await
    );
    tokio::time::sleep(Duration::from_millis(400)).await;

    assert!(cache.set_if_absent("a", "2".to_string(), LONG).await);
    assert_eq!(cache.get("a").await, Some("2".to_string()));
}

#[tokio::test]
async fn set_if_absent_without_lifetime_always_grants() {
    let Some((cache, _, _)) = cache("absent-zero").await else {
        return;
    };

    assert!(
        cache
            .set_if_absent("a", "1".to_string(), Duration::ZERO)
            .await
    );
    assert!(
        cache
            .set_if_absent("a", "1".to_string(), Duration::ZERO)
            .await
    );
}

#[tokio::test]
async fn of_many_callers_at_once_one_gets_the_claim() {
    let Some((cache, _, _)) = cache("race").await else {
        return;
    };
    let cache = Arc::new(cache);

    let mut tasks = Vec::new();
    for _ in 0..20 {
        let cache = Arc::clone(&cache);
        tasks.push(tokio::spawn(async move {
            cache.set_if_absent("claim", "1".to_string(), LONG).await
        }));
    }
    let mut granted = 0;
    for task in tasks {
        if task.await.unwrap() {
            granted += 1;
        }
    }

    assert_eq!(granted, 1);
}

#[tokio::test]
async fn the_entry_is_one_key_with_an_expiry_under_the_prefix() {
    let Some((cache, mut raw, prefix)) = cache("keys").await else {
        return;
    };

    cache.set("abc", "1".to_string(), LONG).await;

    let key = format!("{prefix}:c:abc");
    let value: Option<String> = raw.get(&key).await.unwrap();
    let remaining: i64 = raw.pttl(&key).await.unwrap();
    assert_eq!(value.as_deref(), Some("1"));
    assert!(remaining > 0 && remaining <= 3_600_000);
    let all: Vec<String> = raw.keys(format!("{prefix}:*")).await.unwrap();
    assert_eq!(all, vec![key]);
}

#[tokio::test]
async fn the_debug_output_shows_the_prefix_and_not_the_connection() {
    let Some((cache, _, prefix)) = cache("debug").await else {
        return;
    };

    let shown = format!("{cache:?}");

    assert!(shown.contains(&prefix));
    assert!(!shown.contains("manager"));
    assert!(!shown.contains("127.0.0.1"));
}

#[tokio::test]
async fn caches_with_other_prefixes_do_not_see_each_other() {
    let Some(manager) = support::manager().await else {
        return;
    };
    let one = RedisCache::new(manager.clone()).with_prefix(support::unique_prefix("one"));
    let two = RedisCache::new(manager).with_prefix(support::unique_prefix("two"));

    one.set("a", "1".to_string(), LONG).await;

    assert_eq!(one.get("a").await, Some("1".to_string()));
    assert_eq!(two.get("a").await, None);
}

#[tokio::test]
async fn two_instances_with_one_prefix_share_their_entries() {
    let Some((first, manager, prefix)) = cache("shared").await else {
        return;
    };
    let second = RedisCache::new(manager).with_prefix(prefix);

    first.set("a", "1".to_string(), LONG).await;

    assert_eq!(second.get("a").await, Some("1".to_string()));
    assert!(!second.set_if_absent("a", "2".to_string(), LONG).await);
}

// ---- two bearer layers that share the cache -----------------------------------------------------

#[derive(Clone)]
struct Config {
    provider_url: String,
}

impl AuthenticationConfigProvider for Config {
    fn get_provider_url(&self) -> String {
        self.provider_url.clone()
    }

    fn get_openid_configuration_url(&self) -> Option<String> {
        None
    }

    fn get_expected_audience(&self) -> Option<Vec<String>> {
        Some(vec![CLIENT_ID.to_string()])
    }
}

type Service200 = OidcAuthenticationService<
    tower::util::ServiceFn<fn(Request) -> std::future::Ready<Result<Response, Infallible>>>,
    Config,
    Claims,
>;

fn ok(_: Request) -> std::future::Ready<Result<Response, Infallible>> {
    std::future::ready(Ok(StatusCode::OK.into_response()))
}

fn instance(idp: &Idp, cache: RedisCache) -> Service200 {
    OidcAuthenticationLayer::<Config, Claims>::with_cache(
        Config {
            provider_url: idp.base.clone(),
        },
        Arc::new(cache),
    )
    .layer(service_fn(ok as fn(Request) -> _))
}

async fn get(svc: &mut Service200, token: &str) -> StatusCode {
    let request = Request::builder()
        .uri("/")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    svc.call(request).await.unwrap().status()
}

#[tokio::test]
async fn a_second_instance_uses_what_the_first_fetched() {
    let Some((cache, manager, prefix)) = cache("layers").await else {
        return;
    };
    let idp = Idp::start();
    let token = idp.sign(&idp.claims(CLIENT_ID));
    let mut first = instance(&idp, cache);
    let mut second = instance(&idp, RedisCache::new(manager).with_prefix(prefix));

    assert_eq!(get(&mut first, &token).await, StatusCode::OK);
    assert_eq!(get(&mut second, &token).await, StatusCode::OK);

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

// ---- a server that does not answer --------------------------------------------------------------

/// A cache whose server answers `OK` to every command of the handshake, and then falls silent.
async fn silent_cache() -> RedisCache {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let answering = Arc::new(AtomicBool::new(true));
    let server_answers = Arc::clone(&answering);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answering = Arc::clone(&server_answers);
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    if answering.load(Ordering::SeqCst) {
                        // One command per array header.
                        let commands = buffer[..read].iter().filter(|b| **b == b'*').count();
                        let _ = stream
                            .write_all("+OK\r\n".repeat(commands).as_bytes())
                            .await;
                    }
                }
            });
        }
    });
    let client = redis::Client::open(format!("redis://{address}")).unwrap();
    let config = redis::aio::ConnectionManagerConfig::new()
        .set_response_timeout(Some(Duration::from_millis(200)))
        .set_number_of_retries(0);
    let manager = ConnectionManager::new_with_config(client, config)
        .await
        .unwrap();
    answering.store(false, Ordering::SeqCst);
    RedisCache::new(manager)
}

#[tokio::test]
async fn a_server_that_does_not_answer_is_a_miss() {
    let cache = silent_cache().await;

    cache.set("a", "1".to_string(), LONG).await;

    assert_eq!(cache.get("a").await, None);
}

#[tokio::test]
async fn a_server_that_does_not_answer_still_grants_the_refresh() {
    let cache = silent_cache().await;

    assert!(cache.set_if_absent("a", "1".to_string(), LONG).await);
}

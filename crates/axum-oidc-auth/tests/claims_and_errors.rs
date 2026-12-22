//! The `Claims` extractor and its rejection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use axum_core::{extract::FromRequestParts, response::IntoResponse};
use axum_oidc_auth::{Claims, OidcError};
use http::{Request, StatusCode, request::Parts};

fn parts_with(claims: Option<Claims>) -> Parts {
    let mut request = Request::builder().body(()).unwrap();
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    request.into_parts().0
}

#[tokio::test]
async fn the_extractor_returns_the_validated_claims() {
    let mut parts = parts_with(Some(Claims {
        sub: "user-1".to_string(),
    }));

    let claims = Claims::from_request_parts(&mut parts, &()).await.unwrap();

    assert_eq!(claims.sub, "user-1");
}

#[tokio::test]
async fn the_extractor_refuses_a_request_the_layer_did_not_validate() {
    let mut parts = parts_with(None);

    let rejection = Claims::from_request_parts(&mut parts, &())
        .await
        .unwrap_err();

    assert!(matches!(rejection, OidcError::ConfigurationError(_)));
    assert_eq!(
        rejection.into_response().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[test]
fn claims_round_trip_through_json() {
    let claims: Claims = serde_json::from_str(r#"{"sub":"user-1","extra":"ignored"}"#).unwrap();
    assert_eq!(claims.sub, "user-1");
    assert_eq!(
        serde_json::to_string(&claims).unwrap(),
        r#"{"sub":"user-1"}"#
    );
    assert!(serde_json::from_str::<Claims>(r#"{"name":"no subject"}"#).is_err());
}

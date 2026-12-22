//! The `Claims` extractor and the legacy error type of the crate root.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::error::Error;

use axum_core::{
    extract::FromRequestParts,
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{AuthenticationError, Claims};
use http::{Request, StatusCode, header, request::Parts};

fn parts_with(claims: Option<Claims>) -> Parts {
    let mut request = Request::builder().body(()).unwrap();
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    request.into_parts().0
}

fn challenge(response: &Response) -> &str {
    response.headers()[header::WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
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

    assert!(matches!(rejection, AuthenticationError::InvalidToken));
    assert_eq!(rejection.into_response().status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn the_invalid_token_error_names_the_invalid_token_challenge() {
    let response = AuthenticationError::InvalidToken.into_response();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), r#"Bearer error="invalid_token""#);
}

#[test]
fn the_missing_token_error_gets_a_plain_challenge() {
    let response = AuthenticationError::MissingToken.into_response();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), "Bearer");
}

#[test]
fn the_errors_describe_themselves() {
    assert_eq!(
        AuthenticationError::InvalidToken.to_string(),
        "Invalid token"
    );
    assert_eq!(
        AuthenticationError::MissingToken.to_string(),
        "Missing token"
    );
    let error: &dyn Error = &AuthenticationError::InvalidToken;
    assert!(error.source().is_none());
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

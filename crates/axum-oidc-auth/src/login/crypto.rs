//! Sealing of cookie values and generation of random tokens.

use std::sync::Arc;

#[cfg(feature = "sessions")]
use aws_lc_rs::hmac;
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    constant_time, hkdf, rand,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

/// The shortest secret that is accepted, in bytes.
pub const MIN_SECRET_LEN: usize = 32;

/// Length of the AES-GCM authentication tag in bytes.
const TAG_LEN: usize = 16;

/// Output length marker for HKDF.
struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Encrypts and authenticates cookie values with AES-256-GCM.
///
/// The key is derived from a secret with HKDF-SHA256. Every value is bound to a purpose,
/// so a value sealed for one cookie is rejected when presented as another.
#[derive(Clone)]
pub struct SealingKey {
    aead: Arc<LessSafeKey>,
    /// Whether the keys belong to a namespace, which is a host of the builder. Only stored
    /// sessions need to know.
    #[cfg(feature = "sessions")]
    namespaced: bool,
    /// The key of the index values (see [`SealingKey::index_value`]).
    #[cfg(feature = "sessions")]
    index: Arc<hmac::Key>,
}

impl std::fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealingKey(..)")
    }
}

impl SealingKey {
    /// Derives the key from `secret`.
    ///
    /// # Errors
    /// Returns an error if the secret is shorter than [`MIN_SECRET_LEN`] bytes.
    pub fn from_secret(secret: &[u8]) -> Result<Self, String> {
        Self::derive(secret, None)
    }

    /// Like [`from_secret`](Self::from_secret), with keys that belong to `namespace`: a cookie or a
    /// record that was sealed in one namespace cannot be opened in another, also with the same
    /// secret. The builder uses it to keep the hosts of one application apart.
    pub fn from_secret_in(secret: &[u8], namespace: &str) -> Result<Self, String> {
        Self::derive(secret, Some(namespace))
    }

    fn derive(secret: &[u8], namespace: Option<&str>) -> Result<Self, String> {
        if secret.len() < MIN_SECRET_LEN {
            return Err(format!(
                "the session secret must be at least {MIN_SECRET_LEN} bytes long"
            ));
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"axum-oidc-auth login v1");
        let prk = salt.extract(secret);
        let cookie_info = Self::info(b"cookie encryption", namespace);
        let okm = prk
            .expand(&cookie_info, KeyLen(32))
            .map_err(|_| "key derivation failed".to_string())?;
        let mut key = [0u8; 32];
        okm.fill(&mut key)
            .map_err(|_| "key derivation failed".to_string())?;
        let key = UnboundKey::new(&AES_256_GCM, &key)
            .map_err(|_| "failed to set up the cipher".to_string())?;
        #[cfg(feature = "sessions")]
        let index = {
            let index_info = Self::info(b"session index", namespace);
            let okm = prk
                .expand(&index_info, KeyLen(32))
                .map_err(|_| "key derivation failed".to_string())?;
            let mut index = [0u8; 32];
            okm.fill(&mut index)
                .map_err(|_| "key derivation failed".to_string())?;
            Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &index))
        };
        Ok(Self {
            aead: Arc::new(LessSafeKey::new(key)),
            #[cfg(feature = "sessions")]
            namespaced: namespace.is_some(),
            #[cfg(feature = "sessions")]
            index,
        })
    }

    /// The value under which a store can find the sessions of a `sub` or a `sid`, as lowercase
    /// hexadecimal. It is an HMAC-SHA256 of the value under a key derived from the secret, with
    /// its own `purpose`, so a store learns neither the `sub` nor the `sid`, and a value for one
    /// purpose is not one for another.
    /// Whether the keys belong to a namespace. What cannot be opened with such a key may belong to
    /// another namespace, so it must not be thrown away.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn is_namespaced(&self) -> bool {
        self.namespaced
    }

    /// The context of a derived key: its purpose, and the namespace if there is one. The zero byte
    /// keeps a namespace from being read as part of the purpose.
    fn info<'a>(purpose: &'a [u8], namespace: Option<&'a str>) -> Vec<&'a [u8]> {
        match namespace {
            Some(namespace) => vec![purpose, &[0], namespace.as_bytes()],
            None => vec![purpose],
        }
    }

    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn index_value(&self, purpose: &str, value: &str) -> String {
        use std::fmt::Write as _;
        let mut context = hmac::Context::with_key(&self.index);
        context.update(purpose.as_bytes());
        context.update(&[0]);
        context.update(value.as_bytes());
        context
            .sign()
            .as_ref()
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    /// Encrypts `plaintext` for `purpose` and encodes the result for use in a cookie.
    ///
    /// # Errors
    /// Returns an error if no random nonce can be generated.
    pub fn seal(&self, purpose: &str, plaintext: &[u8]) -> Result<String, String> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce).map_err(|_| "no random data available".to_string())?;
        let mut buffer = plaintext.to_vec();
        self.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(purpose.as_bytes()),
                &mut buffer,
            )
            .map_err(|_| "encryption failed".to_string())?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&buffer);
        Ok(URL_SAFE_NO_PAD.encode(sealed))
    }

    /// Decrypts a value produced by [`seal`](Self::seal) for the same `purpose`.
    ///
    /// Returns `None` if the value is malformed, was altered, was sealed with another key
    /// or was sealed for another purpose.
    #[must_use]
    pub fn open(&self, purpose: &str, sealed: &str) -> Option<Vec<u8>> {
        let sealed = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, encrypted) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut buffer = encrypted.to_vec();
        let plaintext = self
            .aead
            .open_in_place(nonce, Aad::from(purpose.as_bytes()), &mut buffer)
            .ok()?;
        Some(plaintext.to_vec())
    }
}

/// Returns `byte_len` random bytes, base64url encoded without padding.
///
/// # Errors
/// Returns an error if no random data is available.
pub fn random_token(byte_len: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; byte_len];
    rand::fill(&mut bytes).map_err(|_| "no random data available".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Compares two secrets in constant time.
#[must_use]
pub fn secrets_match(a: &str, b: &str) -> bool {
    constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn key() -> SealingKey {
        SealingKey::from_secret(SECRET).expect("valid secret")
    }

    #[test]
    fn a_sealed_value_opens_for_the_same_purpose() {
        let sealed = key().seal("session", b"hello").unwrap();
        assert_eq!(key().open("session", &sealed).unwrap(), b"hello");
    }

    #[test]
    fn a_value_sealed_for_one_purpose_does_not_open_for_another() {
        let sealed = key().seal("login", b"hello").unwrap();
        assert!(key().open("session", &sealed).is_none());
    }

    #[test]
    fn another_key_cannot_open_the_value() {
        let sealed = key().seal("session", b"hello").unwrap();
        let other = SealingKey::from_secret(b"another-secret-another-secret-12").unwrap();
        assert!(other.open("session", &sealed).is_none());
    }

    #[test]
    fn an_altered_value_is_rejected() {
        let sealed = key().seal("session", b"hello").unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(&sealed).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(
            key()
                .open("session", &URL_SAFE_NO_PAD.encode(bytes))
                .is_none()
        );
    }

    #[test]
    fn garbage_is_rejected() {
        for value in ["", "x", "not base64 !!", "AAAA"] {
            assert!(key().open("session", value).is_none(), "{value:?}");
        }
    }

    #[test]
    fn sealing_the_same_value_twice_gives_different_output() {
        assert_ne!(
            key().seal("session", b"hello").unwrap(),
            key().seal("session", b"hello").unwrap()
        );
    }

    #[cfg(feature = "sessions")]
    #[test]
    fn index_values_depend_on_the_value_the_purpose_and_the_secret() {
        let a = key().index_value("bcl-sub", "user-1");
        assert_eq!(a.len(), 64);
        assert_eq!(a, key().index_value("bcl-sub", "user-1"));
        assert_ne!(a, key().index_value("bcl-sub", "user-2"));
        assert_ne!(a, key().index_value("bcl-sid", "user-1"));
        let other = SealingKey::from_secret(b"another-secret-another-secret-12").unwrap();
        assert_ne!(a, other.index_value("bcl-sub", "user-1"));
        assert!(!a.contains("user-1"));
    }

    #[test]
    fn a_short_secret_is_refused() {
        assert!(SealingKey::from_secret(b"too short").is_err());
    }

    #[test]
    fn random_tokens_differ_and_have_the_requested_length() {
        let a = random_token(32).unwrap();
        assert_eq!(a.len(), 43);
        assert_ne!(a, random_token(32).unwrap());
    }

    #[test]
    fn secrets_are_compared_by_value() {
        assert!(secrets_match("abc", "abc"));
        assert!(!secrets_match("abc", "abd"));
        assert!(!secrets_match("abc", "ab"));
    }
}

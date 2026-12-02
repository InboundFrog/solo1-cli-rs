use ciborium::value::Value;

use crate::error::{Error, Result};

/// Extract a CBOR map's key-value pairs, or return an error with context.
///
/// # Errors
/// Returns an error if `v` is not a `Value::Map`.
pub fn expect_map(v: Value, ctx: &str) -> Result<Vec<(Value, Value)>> {
    match v {
        Value::Map(pairs) => Ok(pairs),
        _ => Err(Error::Protocol(format!("{ctx}: expected a CBOR map"))),
    }
}

/// Find a value in a CTAP2 integer-keyed map by key number.
///
/// Matches keys stored as signed or unsigned `Value::Integer` when the key,
/// read as `i64`, equals `key`.
#[must_use]
pub fn find_int_key(pairs: &[(Value, Value)], key: i64) -> Option<&Value> {
    pairs.iter().find_map(|(k, v)| {
        if let Value::Integer(i) = k {
            let ki: i64 = (*i).try_into().ok()?;
            if ki == key {
                return Some(v);
            }
        }
        None
    })
}

/// Find an unsigned integer in a CTAP2 integer-keyed map by key number.
///
/// Returns `None` if the key is absent, the value is not an integer, or the
/// integer does not fit in `u64`.
#[must_use]
pub fn find_uint(pairs: &[(Value, Value)], key: i64) -> Option<u64> {
    match find_int_key(pairs, key)? {
        Value::Integer(i) => (*i).try_into().ok(),
        _ => None,
    }
}

/// Find a value in a text-keyed CBOR map by key name.
#[must_use]
pub fn find_text_key<'a>(pairs: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    pairs.iter().find_map(|(k, v)| {
        if let Value::Text(s) = k
            && s == key
        {
            return Some(v);
        }
        None
    })
}

/// Find a text value in a text-keyed CBOR map by key name.
///
/// Returns `None` if the key is absent or the value is not text.
#[must_use]
pub fn find_text_str<'a>(pairs: &'a [(Value, Value)], key: &str) -> Option<&'a str> {
    match find_text_key(pairs, key)? {
        Value::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

/// Require a value by integer key; error with context if missing.
///
/// # Errors
/// Returns an error if no entry with integer key `key` is present.
pub fn require_int_key<'a>(pairs: &'a [(Value, Value)], key: i64, ctx: &str) -> Result<&'a Value> {
    find_int_key(pairs, key).ok_or_else(|| Error::Protocol(format!("{ctx}: key {key} missing in CBOR map")))
}

/// Extract bytes from a required integer-keyed entry.
///
/// # Errors
/// Returns `Err` if the key is absent or if its value is not `Value::Bytes`.
pub fn require_bytes(pairs: &[(Value, Value)], key: i64, ctx: &str) -> Result<Vec<u8>> {
    match require_int_key(pairs, key, ctx)? {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(Error::Protocol(format!("{ctx}: key {key} is not bytes"))),
    }
}

/// Build a CBOR map from `(i64, Value)` pairs.
pub fn int_map(entries: impl IntoIterator<Item = (i64, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    )
}

/// Wrap a byte vec as a `Value::Bytes`.
pub fn cbor_bytes(b: impl Into<Vec<u8>>) -> Value {
    Value::Bytes(b.into())
}

/// A `PublicKeyCredentialDescriptor`: `{"type": "public-key", "id": <credential id>}`.
pub(crate) fn credential_descriptor(id: impl Into<Vec<u8>>) -> Value {
    Value::Map(vec![
        (cbor_text("type"), cbor_text("public-key")),
        (cbor_text("id"), cbor_bytes(id)),
    ])
}

/// Wrap an `i64` as a `Value::Integer`.
#[must_use]
pub fn cbor_int(i: i64) -> Value {
    Value::Integer(i.into())
}

/// Wrap a string as a `Value::Text`.
pub fn cbor_text(s: impl Into<String>) -> Value {
    Value::Text(s.into())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::cast_possible_truncation
    )]
    use super::*;

    fn sample_pairs() -> Vec<(Value, Value)> {
        vec![
            (Value::Integer(1i64.into()), Value::Text("one".into())),
            (Value::Integer(2i64.into()), Value::Bytes(vec![0xAB])),
            (Value::Integer((-1i64).into()), Value::Integer(42i64.into())),
        ]
    }

    #[test]
    fn test_find_text_str() {
        let pairs = vec![
            (Value::Text("name".into()), Value::Text("alice".into())),
            (Value::Text("id".into()), Value::Bytes(vec![1])),
        ];
        assert_eq!(find_text_str(&pairs, "name"), Some("alice"));
        assert_eq!(find_text_str(&pairs, "id"), None); // not text
        assert_eq!(find_text_str(&pairs, "missing"), None);
        assert_eq!(find_text_str(&sample_pairs(), "name"), None); // integer keys only
    }

    #[test]
    fn test_find_uint() {
        let pairs = sample_pairs();
        assert_eq!(find_uint(&pairs, -1), Some(42));
        // key 1 exists but is not an integer
        assert_eq!(find_uint(&pairs, 1), None);
        // negative values do not fit in u64
        let neg = vec![(Value::Integer(5i64.into()), Value::Integer((-3i64).into()))];
        assert_eq!(find_uint(&neg, 5), None);
        assert_eq!(find_uint(&pairs, 99), None);
    }

    #[test]
    fn test_find_text_key() {
        let pairs = vec![
            (Value::Text("id".into()), Value::Text("abc".into())),
            (Value::Text("name".into()), Value::Bytes(vec![0x01])),
            (Value::Integer(1i64.into()), Value::Text("ignored".into())),
        ];
        assert_eq!(find_text_key(&pairs, "id"), Some(&Value::Text("abc".into())));
        assert_eq!(find_text_key(&pairs, "name"), Some(&Value::Bytes(vec![0x01])));
        assert_eq!(find_text_key(&pairs, "missing"), None);
    }

    #[test]
    fn test_expect_map_ok() {
        let v = Value::Map(vec![]);
        assert!(expect_map(v, "test").is_ok());
    }

    #[test]
    fn test_expect_map_err() {
        let v = Value::Text("not a map".into());
        assert!(expect_map(v, "test").is_err());
    }

    #[test]
    fn test_find_int_key() {
        let pairs = sample_pairs();
        assert_eq!(find_int_key(&pairs, 1), Some(&Value::Text("one".into())));
        assert_eq!(find_int_key(&pairs, 2), Some(&Value::Bytes(vec![0xAB])));
        assert!(find_int_key(&pairs, -1).is_some());
        assert!(find_int_key(&pairs, 99).is_none());
    }

    #[test]
    fn test_require_int_key_ok() {
        let pairs = sample_pairs();
        assert!(require_int_key(&pairs, 1, "ctx").is_ok());
    }

    #[test]
    fn test_require_int_key_err() {
        let pairs = sample_pairs();
        let err = require_int_key(&pairs, 99, "ctx").unwrap_err();
        assert!(err.to_string().contains("99"));
        assert!(err.to_string().contains("ctx"));
    }

    #[test]
    fn test_require_bytes_ok() {
        let pairs = sample_pairs();
        assert_eq!(require_bytes(&pairs, 2, "ctx").unwrap(), vec![0xAB]);
    }

    #[test]
    fn test_require_bytes_wrong_type() {
        let pairs = sample_pairs();
        // key 1 is Text, not Bytes
        assert!(require_bytes(&pairs, 1, "ctx").is_err());
    }

    #[test]
    fn test_int_map_roundtrip() {
        let m = int_map([(1, cbor_int(99)), (2, cbor_bytes(vec![0xFF]))]);
        match m {
            Value::Map(pairs) => {
                assert_eq!(pairs.len(), 2);
                assert_eq!(pairs[0].0, Value::Integer(1i64.into()));
                assert_eq!(pairs[1].0, Value::Integer(2i64.into()));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn test_cbor_helpers() {
        assert_eq!(cbor_int(42), Value::Integer(42i64.into()));
        assert_eq!(cbor_bytes(vec![1u8, 2, 3]), Value::Bytes(vec![1, 2, 3]));
        assert_eq!(cbor_text("hi"), Value::Text("hi".into()));
    }
}

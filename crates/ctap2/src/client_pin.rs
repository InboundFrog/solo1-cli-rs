//! authenticatorClientPIN (0x06) setPin and changePin (PIN/UV Auth Protocol One).
use crate::cbor::{cbor_bytes, cbor_int, int_map};
use crate::{ClientPinSession, Result, check_ctap_status, ctap2_call, get_key_agreement, validate_new_pin};
use solo_ctaphid::HidDevice;

/// Set the PIN on a key that has none (CTAP 2.1 section 6.5.5.5).
///
/// Steps: check the new PIN (see [`validate_new_pin`]) before any device traffic, then
///   1. getKeyAgreement (subcommand 0x02) to get the device's public key
///   2. ECDH with an ephemeral P-256 key, to derive the shared secret
///   3. AES-256-CBC encrypt the padded PIN → newPinEnc
///   4. HMAC-SHA-256(shared secret, newPinEnc)[0..16] → pinUvAuthParam
///   5. setPin (subcommand 0x03) with keyAgreement, pinUvAuthParam, newPinEnc
///
/// # Errors
/// Returns [`crate::Error::Protocol`] if the PIN is too short, too long or ends in a zero
/// byte, propagates key agreement, crypto and transport errors, and returns an error
/// if the device rejects the setPin command.
pub fn set_pin(hid: &impl HidDevice, new_pin: &str) -> Result<()> {
    validate_new_pin(new_pin)?;

    let dev_pub_key = get_key_agreement(hid)?;
    let session = ClientPinSession::new(&dev_pub_key)?;

    let new_pin_enc = session.encrypt_pin(new_pin)?;
    let pin_uv_auth_param = session.authenticate(&new_pin_enc)?;

    let set_pin_cbor = int_map([
        (0x01, cbor_int(1)),                   // pinUvAuthProtocol = 1
        (0x02, cbor_int(3)),                   // subCommand = setPin
        (0x03, session.ephemeral_pub_key),     // keyAgreement
        (0x04, cbor_bytes(pin_uv_auth_param)), // pinUvAuthParam
        (0x05, cbor_bytes(new_pin_enc)),       // newPinEnc
    ]);

    // authenticatorClientPIN (0x06)
    let response = ctap2_call(hid, 0x06, &set_pin_cbor)?;
    check_ctap_status(&response, "setPIN")
}

/// Change the PIN of a key that has one (CTAP 2.1 section 6.5.5.6).
///
/// Steps: check the new PIN (see [`validate_new_pin`]) before any device traffic, then
///   1. getKeyAgreement (subcommand 0x02) to get the device's public key
///   2. ECDH with an ephemeral P-256 key, to derive the shared secret
///   3. AES-256-CBC encrypt SHA-256(old PIN)[0..16] → pinHashEnc
///   4. AES-256-CBC encrypt the padded new PIN → newPinEnc
///   5. HMAC-SHA-256(shared secret, newPinEnc || pinHashEnc)[0..16] → pinUvAuthParam
///   6. changePin (subcommand 0x04) with keyAgreement, pinUvAuthParam, newPinEnc, pinHashEnc
///
/// # Errors
/// Returns [`crate::Error::Protocol`] if the new PIN is too short, too long or ends in a
/// zero byte, propagates key agreement, crypto and transport errors, and returns an
/// error if the device rejects the changePin command (for example a wrong old PIN).
pub fn change_pin(hid: &impl HidDevice, old_pin: &str, new_pin: &str) -> Result<()> {
    validate_new_pin(new_pin)?;

    let dev_pub_key = get_key_agreement(hid)?;
    let session = ClientPinSession::new(&dev_pub_key)?;

    let pin_hash_enc = session.encrypt_pin_hash(old_pin)?;
    let new_pin_enc = session.encrypt_pin(new_pin)?;

    let mut auth_msg = new_pin_enc.clone();
    auth_msg.extend_from_slice(&pin_hash_enc);
    let pin_uv_auth_param = session.authenticate(&auth_msg)?;

    let change_pin_cbor = int_map([
        (0x01, cbor_int(1)),                       // pinUvAuthProtocol = 1
        (0x02, cbor_int(4)),                       // subCommand = changePin
        (0x03, session.ephemeral_pub_key),         // keyAgreement
        (0x04, cbor_bytes(pin_uv_auth_param)),     // pinUvAuthParam (16 bytes)
        (0x05, cbor_bytes(new_pin_enc)),           // newPinEnc (64 bytes)
        (0x06, cbor_bytes(pin_hash_enc.to_vec())), // pinHashEnc (16 bytes)
    ]);

    // authenticatorClientPIN (0x06)
    let response = ctap2_call(hid, 0x06, &change_pin_cbor)?;
    check_ctap_status(&response, "changePIN")
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects
    )]
    use super::*;
    use crate::{Error, aes256_cbc_decrypt, cose_to_public_key, pin_uv_auth};
    use ciborium::value::Value;
    use sha2::{Digest as _, Sha256};
    use solo_ctaphid::mock::MockDevice;

    const DEV_SCALAR: [u8; 32] = [0x42; 32];

    /// Device with a fixed key: answers getKeyAgreement, then each of `then` in order.
    fn recorder(then: Vec<Vec<u8>>) -> MockDevice {
        let dev = p256::SecretKey::from_slice(&DEV_SCALAR).unwrap();
        let point = p256::Sec1Point::from(&dev.public_key());
        let cose = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (Value::Integer((-2).into()), Value::Bytes(point.x().unwrap().to_vec())),
            (Value::Integer((-3).into()), Value::Bytes(point.y().unwrap().to_vec())),
        ]);
        let mut ka = vec![0x00];
        ciborium::ser::into_writer(&Value::Map(vec![(Value::Integer(1.into()), cose)]), &mut ka).unwrap();
        let mut responses = vec![Ok(ka)];
        responses.extend(then.into_iter().map(Ok));
        MockDevice::new(responses)
    }

    /// Parse request `n` as a clientPIN request: the map and the shared secret the
    /// device derives from its keyAgreement field.
    fn parse(dev: &MockDevice, n: usize) -> (Vec<(i64, Value)>, [u8; 32]) {
        let (cmd, req) = dev.requests.borrow()[n].clone();
        assert_eq!(cmd, solo_ctaphid::CTAPHID_CBOR);
        assert_eq!(req[0], 0x06, "authenticatorClientPIN");
        let Value::Map(pairs) = ciborium::de::from_reader::<Value, _>(&req[1..]).unwrap() else {
            panic!("request is not a map");
        };
        let map: Vec<(i64, Value)> = pairs
            .into_iter()
            .map(|(k, v)| (i64::try_from(k.as_integer().unwrap()).unwrap(), v))
            .collect();
        let Value::Map(cose) = &map.iter().find(|(k, _)| *k == 3).unwrap().1 else {
            panic!("keyAgreement is not a map");
        };
        let platform = cose_to_public_key(cose).unwrap();
        let scalar = p256::NonZeroScalar::try_from(&DEV_SCALAR[..]).unwrap();
        let (secret, _) = crate::ecdh_shared_secret(&platform, &scalar).unwrap();
        (map, *secret)
    }

    fn bytes(map: &[(i64, Value)], key: i64) -> Vec<u8> {
        match &map.iter().find(|(k, _)| *k == key).unwrap().1 {
            Value::Bytes(b) => b.clone(),
            other => panic!("key {key}: {other:?}"),
        }
    }

    fn int(map: &[(i64, Value)], key: i64) -> i64 {
        i64::try_from(map.iter().find(|(k, _)| *k == key).unwrap().1.as_integer().unwrap()).unwrap()
    }

    fn padded(pin: &str) -> Vec<u8> {
        let mut v = pin.as_bytes().to_vec();
        v.resize(64, 0);
        v
    }

    #[test]
    fn test_set_pin_request_cbor() {
        let dev = recorder(vec![vec![0x00]]);
        set_pin(&dev, "123456").unwrap();
        assert_eq!(dev.requests.borrow().len(), 2);
        // request 0 is getKeyAgreement: {1: 1, 2: 2}
        assert_eq!(dev.requests.borrow()[0].1, [0x06, 0xA2, 0x01, 0x01, 0x02, 0x02]);

        let (map, secret) = parse(&dev, 1);
        let keys: Vec<i64> = map.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, [1, 2, 3, 4, 5]);
        assert_eq!(int(&map, 1), 1, "pinUvAuthProtocol");
        assert_eq!(int(&map, 2), 3, "subCommand setPin");
        let new_pin_enc = bytes(&map, 5);
        assert_eq!(new_pin_enc.len(), 64);
        assert_eq!(
            bytes(&map, 4),
            pin_uv_auth(&secret, &new_pin_enc).unwrap(),
            "pinUvAuthParam"
        );
        assert_eq!(bytes(&map, 4).len(), 16);
        assert_eq!(*aes256_cbc_decrypt(&secret, &new_pin_enc).unwrap(), padded("123456"));
    }

    #[test]
    fn test_set_pin_rejects_bad_pin_before_any_traffic() {
        let dev = recorder(vec![]);
        for pin in ["123", "12345\0", &"x".repeat(64)] {
            assert!(matches!(set_pin(&dev, pin), Err(Error::Protocol(_))), "{pin:?}");
        }
        assert!(dev.requests.borrow().is_empty());
    }

    #[test]
    fn test_set_pin_device_rejection() {
        let dev = recorder(vec![vec![0x37]]);
        let err = set_pin(&dev, "123456").unwrap_err();
        assert!(err.to_string().contains("setPIN"), "{err}");
        assert!(err.to_string().contains("PIN policy violation"), "{err}");
    }

    #[test]
    fn test_change_pin_request_cbor() {
        let dev = recorder(vec![vec![0x00]]);
        change_pin(&dev, "oldpin", "123456").unwrap();
        assert_eq!(dev.requests.borrow().len(), 2);
        assert_eq!(dev.requests.borrow()[0].1, [0x06, 0xA2, 0x01, 0x01, 0x02, 0x02]);

        let (map, secret) = parse(&dev, 1);
        let keys: Vec<i64> = map.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, [1, 2, 3, 4, 5, 6]);
        assert_eq!(int(&map, 1), 1, "pinUvAuthProtocol");
        assert_eq!(int(&map, 2), 4, "subCommand changePin");
        let new_pin_enc = bytes(&map, 5);
        let pin_hash_enc = bytes(&map, 6);
        assert_eq!(new_pin_enc.len(), 64);
        assert_eq!(pin_hash_enc.len(), 16);
        let mut msg = new_pin_enc.clone();
        msg.extend_from_slice(&pin_hash_enc);
        assert_eq!(bytes(&map, 4), pin_uv_auth(&secret, &msg).unwrap(), "pinUvAuthParam");
        assert_eq!(*aes256_cbc_decrypt(&secret, &new_pin_enc).unwrap(), padded("123456"));
        let want_hash = Sha256::digest(b"oldpin");
        assert_eq!(*aes256_cbc_decrypt(&secret, &pin_hash_enc).unwrap(), want_hash[..16]);
    }

    #[test]
    fn test_change_pin_rejects_bad_new_pin_before_any_traffic() {
        let dev = recorder(vec![]);
        for pin in ["123", "12345\0", &"x".repeat(64)] {
            assert!(
                matches!(change_pin(&dev, "oldpin", pin), Err(Error::Protocol(_))),
                "{pin:?}"
            );
        }
        assert!(dev.requests.borrow().is_empty());
    }

    #[test]
    fn test_change_pin_device_rejection() {
        let dev = recorder(vec![vec![0x31]]);
        let err = change_pin(&dev, "oldpin", "123456").unwrap_err();
        assert!(err.to_string().contains("changePIN"), "{err}");
        assert!(err.to_string().contains("PIN invalid"), "{err}");
    }
}

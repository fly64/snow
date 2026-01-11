// JarvisPAI AAD + Nonce Tests
//
// Tests for write_message_with_ad() and read_message_with_ad() extensions

use snow::Builder;

fn complete_handshake() -> (snow::TransportState, snow::TransportState) {
    let pattern: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap();

    let mut initiator = Builder::new(pattern.clone())
        .local_private_key(&[0x11; 32])
        .unwrap()
        .build_initiator()
        .unwrap();

    let mut responder = Builder::new(pattern)
        .local_private_key(&[0x22; 32])
        .unwrap()
        .build_responder()
        .unwrap();

    // Handshake phase (msg1, msg2, msg3)
    let mut buf1 = vec![0u8; 65535];
    let mut buf2 = vec![0u8; 65535];

    // -> e
    let len = initiator.write_message(&[], &mut buf1).unwrap();
    let _ = responder.read_message(&buf1[..len], &mut buf2).unwrap();

    // <- e, ee, s, es
    let len = responder.write_message(&[], &mut buf1).unwrap();
    let _ = initiator.read_message(&buf1[..len], &mut buf2).unwrap();

    // -> s, se
    let len = initiator.write_message(&[], &mut buf1).unwrap();
    let _ = responder.read_message(&buf1[..len], &mut buf2).unwrap();

    // Switch to transport mode
    let i_transport = initiator.into_transport_mode().unwrap();
    let r_transport = responder.into_transport_mode().unwrap();

    (i_transport, r_transport)
}

#[test]
fn test_write_read_with_ad_roundtrip() {
    let (mut i_transport, mut r_transport) = complete_handshake();

    // Test encrypt/decrypt with AAD
    let plaintext = b"Hello World";
    let aad = br#"{"session_id":"test-001","subtype":"chat_message"}"#;
    let nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];

    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let ct_len = i_transport
        .write_message_with_ad(plaintext, aad, &nonce, &mut ciphertext)
        .unwrap();

    let mut decrypted = vec![0u8; plaintext.len()];
    let pt_len = r_transport
        .read_message_with_ad(&ciphertext[..ct_len], aad, &nonce, &mut decrypted)
        .unwrap();

    assert_eq!(&decrypted[..pt_len], plaintext);
}

#[test]
fn test_aad_mismatch_fails() {
    let (mut i_transport, mut r_transport) = complete_handshake();

    let plaintext = b"Hello";
    let aad_encrypt = b"correct_aad";
    let aad_decrypt = b"wrong_aad";
    let nonce = [0x42; 12];

    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let ct_len = i_transport
        .write_message_with_ad(plaintext, aad_encrypt, &nonce, &mut ciphertext)
        .unwrap();

    let mut decrypted = vec![0u8; plaintext.len()];
    let result = r_transport
        .read_message_with_ad(&ciphertext[..ct_len], aad_decrypt, &nonce, &mut decrypted);

    assert!(result.is_err(), "AAD mismatch should cause decrypt failure");
}

#[test]
fn test_nonce_mismatch_fails() {
    let (mut i_transport, mut r_transport) = complete_handshake();

    let plaintext = b"Hello";
    let aad = b"test_aad";
    let nonce_encrypt = [0x01; 12];
    let nonce_decrypt = [0x02; 12];

    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let ct_len = i_transport
        .write_message_with_ad(plaintext, aad, &nonce_encrypt, &mut ciphertext)
        .unwrap();

    let mut decrypted = vec![0u8; plaintext.len()];
    let result = r_transport
        .read_message_with_ad(&ciphertext[..ct_len], aad, &nonce_decrypt, &mut decrypted);

    assert!(result.is_err(), "Nonce mismatch should cause decrypt failure");
}

#[test]
fn test_empty_aad_works() {
    let (mut i_transport, mut r_transport) = complete_handshake();

    let plaintext = b"Hello";
    let empty_aad = b"";
    let nonce = [0x42; 12];

    // Encrypt with empty AAD
    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let ct_len = i_transport
        .write_message_with_ad(plaintext, empty_aad, &nonce, &mut ciphertext)
        .unwrap();

    // Decrypt with empty AAD
    let mut decrypted = vec![0u8; plaintext.len()];
    let pt_len = r_transport
        .read_message_with_ad(&ciphertext[..ct_len], empty_aad, &nonce, &mut decrypted)
        .unwrap();

    assert_eq!(&decrypted[..pt_len], plaintext);
}

#[test]
fn test_android_compatible_aad_format() {
    let (mut i_transport, mut r_transport) = complete_handshake();

    // Android SecureChannel.kt format
    let session_id = "test-session-001";
    let subtype = "chat_message";
    let aad = format!(r#"{{"session_id":"{}","subtype":"{}"}}"#, session_id, subtype);
    let aad_bytes = aad.as_bytes();

    let plaintext = b"Test message";
    let nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];

    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let ct_len = i_transport
        .write_message_with_ad(plaintext, aad_bytes, &nonce, &mut ciphertext)
        .unwrap();

    let mut decrypted = vec![0u8; plaintext.len()];
    let pt_len = r_transport
        .read_message_with_ad(&ciphertext[..ct_len], aad_bytes, &nonce, &mut decrypted)
        .unwrap();

    assert_eq!(&decrypted[..pt_len], plaintext);
}

use dpapi_ng::gkdi::{
    compute_l2_key, kdf_context, GroupKeyEnvelope, KdfParameters, KeyIdentifier, RootKeyId,
};
use dpapi_ng::kdf::{kdf, kds_service_label, HashAlg};
use dpapi_ng::{cms, decrypt_with_kek, laps_password_from_json, DpapiError, LapsBlob};
// After the 0.2 wiring, gkdi/kdf functions surface `ms_gkdi::GkdiError` directly. `?` at the
// call site keeps working via `From<GkdiError> for DpapiError`, but tests that pattern-match
// the concrete variant have to name the source error type.
use ms_gkdi::GkdiError;

const ROOT: RootKeyId = RootKeyId([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);

fn utf16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

fn key_identifier(l0: i32, l1: i32, l2: i32) -> KeyIdentifier {
    KeyIdentifier {
        version: 1,
        flags: 0,
        l0,
        l1,
        l2,
        root_key_id: ROOT,
        kdf_algorithm: "SP800_108_CTR_HMAC".into(),
        kdf_parameters: KdfParameters {
            hash: HashAlg::Sha512,
        }
        .to_bytes(),
        secret_algorithm: "DH".into(),
        secret_parameters: vec![0xaa; 8],
        private_key_length: 512,
        public_key_length: 2048,
        domain_name: "testlab.local".into(),
        forest_name: "testlab.local".into(),
    }
}

// ── structures ────────────────────────────────────────────────────────────────

#[test]
fn kdf_parameters_round_trip() {
    for hash in [
        HashAlg::Sha1,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ] {
        let p = KdfParameters { hash };
        assert_eq!(KdfParameters::parse(&p.to_bytes()).unwrap(), p);
    }
}

#[test]
fn key_identifier_round_trips() {
    let k = key_identifier(361, 7, 19);
    let bytes = k.to_bytes();
    let back = KeyIdentifier::parse(&bytes).unwrap();
    assert_eq!(back, k);
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.hash().unwrap(), HashAlg::Sha512);
    assert!(!back.is_public_key());
}

#[test]
fn key_identifier_rejects_foreign_bytes() {
    let mut bytes = key_identifier(1, 1, 1).to_bytes();
    bytes[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // clobber the KDSK magic
    assert!(matches!(
        KeyIdentifier::parse(&bytes),
        Err(GkdiError::BadMagic { .. })
    ));
}

#[test]
fn truncation_anywhere_is_an_error_not_a_panic() {
    let bytes = key_identifier(1, 2, 3).to_bytes();
    for cut in 0..bytes.len() {
        let _ = KeyIdentifier::parse(&bytes[..cut]);
    }
}

#[test]
fn root_key_id_renders_as_a_guid() {
    assert_eq!(ROOT.to_string(), "04030201-0605-0807-090a-0b0c0d0e0f10");
}

// ── the key tree ──────────────────────────────────────────────────────────────

fn envelope(l0: i32, l1: i32, l2: i32, l1_key: Vec<u8>, l2_key: Vec<u8>) -> GroupKeyEnvelope {
    GroupKeyEnvelope {
        version: 1,
        flags: 0,
        l0,
        l1,
        l2,
        root_key_id: ROOT,
        kdf_algorithm: "SP800_108_CTR_HMAC".into(),
        kdf_parameters: KdfParameters {
            hash: HashAlg::Sha512,
        }
        .to_bytes(),
        secret_algorithm: String::new(),
        secret_parameters: Vec::new(),
        private_key_length: 512,
        public_key_length: 2048,
        domain_name: "testlab.local".into(),
        forest_name: "testlab.local".into(),
        l1_key,
        l2_key,
    }
}

#[test]
fn the_exact_node_needs_no_derivation() {
    let l2 = vec![0x11; 64];
    let env = envelope(361, 7, 19, vec![0x22; 64], l2.clone());
    assert_eq!(compute_l2_key(&env, 7, 19).unwrap(), l2);
}

#[test]
fn stepping_down_the_l2_chain_matches_the_kdf() {
    let seed = vec![0x11; 64];
    let env = envelope(361, 7, 19, vec![0x22; 64], seed.clone());

    let want = kdf(
        HashAlg::Sha512,
        &seed,
        &kds_service_label(),
        &kdf_context(ROOT, 361, 7, 18),
        64,
    );
    assert_eq!(compute_l2_key(&env, 7, 18).unwrap(), want);

    // Two steps down is the same chain applied twice.
    let want2 = kdf(
        HashAlg::Sha512,
        &want,
        &kds_service_label(),
        &kdf_context(ROOT, 361, 7, 17),
        64,
    );
    assert_eq!(compute_l2_key(&env, 7, 17).unwrap(), want2);
}

#[test]
fn the_tree_is_one_way() {
    // A key for L2=19 cannot produce the key for L2=20; deriving "up" must not silently
    // return the seed we started from.
    let env = envelope(361, 7, 19, vec![0x22; 64], vec![0x11; 64]);
    let up = compute_l2_key(&env, 7, 20).unwrap();
    assert_ne!(up, vec![0x11; 64]);
    // Going up re-seeds from L1, so it must differ from any downward step too.
    assert_ne!(up, compute_l2_key(&env, 7, 18).unwrap());
}

#[test]
fn a_different_l1_branch_reseeds_from_the_l1_key() {
    let env = envelope(361, 7, 19, vec![0x22; 64], vec![0x11; 64]);
    let other = compute_l2_key(&env, 5, 19).unwrap();
    assert_ne!(other, compute_l2_key(&env, 7, 19).unwrap());
}

#[test]
fn a_later_node_without_an_l1_key_is_refused_not_looped() {
    // Regression: walking "up" the L2 chain has to re-seed from L1. With no L1 key there is
    // nothing to re-seed from, and the old code spun forever decrementing past zero.
    let env = envelope(361, 7, 19, Vec::new(), vec![0x11; 64]);
    assert!(matches!(
        compute_l2_key(&env, 7, 20),
        Err(GkdiError::MissingSeedKey("L1"))
    ));
}

#[test]
fn out_of_range_indices_are_rejected() {
    let env = envelope(361, 7, 19, vec![0x22; 64], vec![0x11; 64]);
    assert!(matches!(
        compute_l2_key(&env, 32, 0),
        Err(GkdiError::BadTreeIndex { .. })
    ));
    assert!(matches!(
        compute_l2_key(&env, 0, -1),
        Err(GkdiError::BadTreeIndex { .. })
    ));
}

#[test]
fn kdf_output_is_deterministic_and_the_requested_length() {
    for len in [16usize, 32, 64, 100] {
        let a = kdf(HashAlg::Sha256, b"secret", b"label", b"context", len);
        let b = kdf(HashAlg::Sha256, b"secret", b"label", b"context", len);
        assert_eq!(a, b);
        assert_eq!(a.len(), len);
    }
    // Length is bound into the derivation, so a longer request is not a prefix extension.
    let short = kdf(HashAlg::Sha256, b"secret", b"label", b"ctx", 32);
    let long = kdf(HashAlg::Sha256, b"secret", b"label", b"ctx", 64);
    assert_ne!(&long[..32], &short[..]);
}

// ── wiring: dpapi-ng modules are re-exports of ms-gkdi ────────────────────────

#[test]
fn dpapi_gkdi_and_ms_gkdi_are_the_same_types() {
    // The wiring is bit-for-bit: KeyIdentifier / GroupKeyEnvelope live in ms-gkdi, dpapi-ng
    // just re-exports them. Prove it — a value built via the dpapi-ng path must be usable
    // through the ms-gkdi path unchanged (same TypeId), and derivations must agree on the
    // last byte, not just "some non-empty vec".
    fn same_type<T: 'static>(_: &T, _: &T) {}
    let env_dpapi: dpapi_ng::gkdi::GroupKeyEnvelope =
        envelope(1, 0, 0, vec![0x99; 64], vec![0x77; 64]);
    let env_ms: ms_gkdi::gkdi::GroupKeyEnvelope = env_dpapi.clone();
    same_type(&env_dpapi, &env_ms);

    let via_dpapi = dpapi_ng::gkdi::compute_l2_key(&env_dpapi, 0, 5).unwrap();
    let via_ms = ms_gkdi::gkdi::compute_l2_key(&env_ms, 0, 5).unwrap();
    assert_eq!(via_dpapi, via_ms);

    // And the error type conversion — a GkdiError bubbling through `?` must land as the
    // corresponding DpapiError variant, so 0.1.x callers using `Result<_, DpapiError>` see
    // no behavioural change.
    let bad = envelope(1, 0, 0, Vec::new(), vec![0x11; 64]);
    let e: DpapiError = ms_gkdi::gkdi::compute_l2_key(&bad, 0, 20)
        .unwrap_err()
        .into();
    assert_eq!(e, DpapiError::MissingSeedKey("L1"));
}

// ── CMS ───────────────────────────────────────────────────────────────────────

/// Minimal DER writer, enough to build the blob shape Windows produces.
mod der_write {
    pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(value);
        out
    }
    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x31, &parts.concat())
    }
    /// `1.2.840.113549.1.7.3` and friends, encoded by hand.
    pub fn oid(dotted: &str) -> Vec<u8> {
        let n: Vec<u128> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
        let mut body = vec![(n[0] * 40 + n[1]) as u8];
        for v in &n[2..] {
            let mut stack = Vec::new();
            let mut v = *v;
            stack.push((v & 0x7F) as u8);
            v >>= 7;
            while v > 0 {
                stack.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            stack.reverse();
            body.extend_from_slice(&stack);
        }
        tlv(0x06, &body)
    }
}

/// Build a real, decryptable DPAPI-NG blob: wrap a CEK under a KEK, GCM-encrypt the content,
/// and package both the way Windows does.
fn build_blob(kek: &[u8; 32], cek: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use aes_kw::KekAes256;
    use der_write::*;

    let mut wrapped = vec![0u8; cek.len() + 8];
    KekAes256::from(*kek).wrap(cek, &mut wrapped).unwrap();

    let ciphertext = Aes256Gcm::new_from_slice(cek)
        .unwrap()
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .unwrap();

    let kekid = seq(&[tlv(0x04, &key_identifier(361, 7, 19).to_bytes())]);
    let kek_recipient = tlv(
        0xA2,
        &[
            tlv(0x02, &[4]),                   // version
            kekid,                             // kekid
            seq(&[oid(cms::OID_AES256_WRAP)]), // keyEncryptionAlgorithm
            tlv(0x04, &wrapped),               // encryptedKey
        ]
        .concat(),
    );

    let gcm_params = seq(&[tlv(0x04, nonce), tlv(0x02, &[12])]);
    let enc_content_info = seq(&[
        oid("1.2.840.113549.1.7.1"),
        seq(&[oid(cms::OID_AES256_GCM), gcm_params]),
        tlv(0x80, &ciphertext), // [0] IMPLICIT OCTET STRING
    ]);

    let enveloped = seq(&[tlv(0x02, &[2]), set(&[kek_recipient]), enc_content_info]);
    seq(&[oid(cms::OID_ENVELOPED_DATA), tlv(0xA0, &enveloped)])
}

#[test]
fn parses_and_decrypts_a_real_cms_blob() {
    let kek = [0x42u8; 32];
    let cek = [0x24u8; 32];
    let nonce = [0x07u8; 12];
    let secret = utf16z(r#"{"n":"Administrator","t":"1d9…","p":"Zikurat2003$"}"#);

    let raw = build_blob(&kek, &cek, &nonce, &secret);
    let blob = cms::ProtectedBlob::parse(&raw).unwrap();

    assert_eq!(blob.key_wrap_oid, cms::OID_AES256_WRAP);
    assert_eq!(blob.content_cipher_oid, cms::OID_AES256_GCM);
    assert_eq!(blob.nonce, nonce);
    assert_eq!(blob.tag_len, 12);
    assert_eq!(blob.key_identifier.l0, 361);
    assert_eq!(blob.key_identifier.l1, 7);
    assert_eq!(blob.key_identifier.l2, 19);
    assert_eq!(blob.key_identifier.root_key_id, ROOT);

    let plain = decrypt_with_kek(&blob, &kek).unwrap();
    assert_eq!(plain, secret);
    assert_eq!(
        laps_password_from_json(&plain).as_deref(),
        Some("Zikurat2003$")
    );
}

#[test]
fn a_wrong_kek_fails_loudly() {
    let raw = build_blob(&[0x42; 32], &[0x24; 32], &[0x07; 12], b"secret");
    let blob = cms::ProtectedBlob::parse(&raw).unwrap();
    assert!(matches!(
        decrypt_with_kek(&blob, &[0x43; 32]),
        Err(DpapiError::KeyUnwrap)
    ));
}

#[test]
fn a_truncated_cms_blob_is_an_error_not_a_panic() {
    let raw = build_blob(&[0x42; 32], &[0x24; 32], &[0x07; 12], b"secret");
    for cut in 0..raw.len() {
        let _ = cms::ProtectedBlob::parse(&raw[..cut]);
    }
}

// ── LAPS wrapper ──────────────────────────────────────────────────────────────

#[test]
fn laps_header_is_stripped() {
    let inner = build_blob(&[0x42; 32], &[0x24; 32], &[0x07; 12], b"x");
    let mut attr = Vec::new();
    attr.extend_from_slice(&0x01DA_0000u32.to_le_bytes()); // timestamp upper
    attr.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // timestamp lower
    attr.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    attr.extend_from_slice(&0u32.to_le_bytes());
    attr.extend_from_slice(&inner);

    let laps = LapsBlob::parse(&attr).unwrap();
    assert_eq!(laps.update_timestamp, 0x01DA_0000_1234_5678);
    assert_eq!(laps.blob, inner);
    assert!(laps.protected().is_ok());
}

#[test]
fn laps_json_password_is_extracted() {
    let json = utf16z(r#"{"n":"Administrator","t":"1db1a2b","p":"P@ssw0rd!"}"#);
    assert_eq!(laps_password_from_json(&json).as_deref(), Some("P@ssw0rd!"));
    assert_eq!(laps_password_from_json(&utf16z("{}")), None);
}

#[cfg(feature = "verify")]
use std::any::Any;
#[cfg(feature = "verify")]
use std::collections::HashSet;
#[cfg(feature = "verify")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "verify")]
use auth_vector::{
    hex32_bytes, parse_audience, strip_0x, Authoriser, Cfg, Check, Evidence, Identity, Outcome,
    Scheme,
};
#[cfg(feature = "verify")]
use k256::schnorr::signature::hazmat::PrehashVerifier;
use k256::schnorr::SigningKey;
#[cfg(feature = "verify")]
use k256::schnorr::{Signature, VerifyingKey};
#[cfg(feature = "verify")]
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const NAME: &str = "voucher";
pub const VOUCHER_VERSION: u8 = 1;
pub const VOUCHER_LEN: usize = 93;

const BODY_LEN: usize = 29;
const SIGNING_DOMAIN: &[u8] = b"logos-voucher-v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoucherPayload {
    pub version: u8,
    pub voucher_id: [u8; 16],
    pub expires_at: u64,
    pub max_uses: u32,
    pub signature: [u8; 64],
}

fn encode_body(voucher_id: [u8; 16], expires_at: u64, max_uses: u32) -> [u8; BODY_LEN] {
    let mut body = [0u8; BODY_LEN];
    body[0] = VOUCHER_VERSION;
    body[1..17].copy_from_slice(&voucher_id);
    body[17..25].copy_from_slice(&expires_at.to_be_bytes());
    body[25..29].copy_from_slice(&max_uses.to_be_bytes());
    body
}

fn signing_digest(audience: &str, body: &[u8; BODY_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SIGNING_DOMAIN);
    h.update((audience.len() as u32).to_be_bytes());
    h.update(audience.as_bytes());
    h.update(body);
    h.finalize().into()
}

pub fn decode_voucher(bytes: &[u8]) -> Result<VoucherPayload, String> {
    if bytes.len() != VOUCHER_LEN {
        return Err(format!(
            "voucher must be {VOUCHER_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let version = bytes[0];
    if version != VOUCHER_VERSION {
        return Err(format!("unsupported voucher version: {version}"));
    }
    let voucher_id: [u8; 16] = bytes[1..17]
        .try_into()
        .expect("invariant: 16-byte slice converts to [u8; 16]");
    let expires_at = u64::from_be_bytes(
        bytes[17..25]
            .try_into()
            .expect("invariant: 8-byte slice converts to [u8; 8]"),
    );
    let max_uses = u32::from_be_bytes(
        bytes[25..29]
            .try_into()
            .expect("invariant: 4-byte slice converts to [u8; 4]"),
    );
    if max_uses == 0 {
        return Err("voucher max_uses must be >= 1".into());
    }
    let signature: [u8; 64] = bytes[29..93]
        .try_into()
        .expect("invariant: 64-byte slice converts to [u8; 64]");
    Ok(VoucherPayload {
        version,
        voucher_id,
        expires_at,
        max_uses,
        signature,
    })
}

pub fn issue_voucher(
    signing_key_bytes: &[u8; 32],
    audience: &str,
    voucher_id: [u8; 16],
    expires_at: u64,
    max_uses: u32,
) -> Result<Vec<u8>, String> {
    if max_uses == 0 {
        return Err("voucher max_uses must be >= 1".into());
    }
    let sk = SigningKey::from_bytes(signing_key_bytes)
        .map_err(|e| format!("issuer signing key: {e}"))?;
    let body = encode_body(voucher_id, expires_at, max_uses);
    let digest = signing_digest(audience, &body);
    let sig = sk
        .sign_prehash_with_aux_rand(&digest, &[0u8; 32])
        .map_err(|e| format!("voucher sign: {e}"))?;
    let mut out = Vec::with_capacity(VOUCHER_LEN);
    out.extend_from_slice(&body);
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

pub fn issuer_pubkey_hex(signing_key_bytes: &[u8; 32]) -> Result<String, String> {
    let sk = SigningKey::from_bytes(signing_key_bytes)
        .map_err(|e| format!("issuer signing key: {e}"))?;
    Ok(hex::encode(sk.verifying_key().to_bytes()))
}

pub struct Voucher;

#[cfg(feature = "verify")]
struct Config {
    issuers: Vec<VerifyingKey>,
    audience: String,
    revoked: HashSet<[u8; 16]>,
}

#[cfg(feature = "verify")]
struct VoucherEvidence {
    payload: VoucherPayload,
    raw: [u8; VOUCHER_LEN],
}

#[cfg(feature = "verify")]
fn parse_voucher_id_hex(s: &str) -> Result<[u8; 16], String> {
    let h = strip_0x(s.trim());
    let bytes = hex::decode(h).map_err(|e| format!("config.revoked entry '{s}': {e}"))?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        format!(
            "config.revoked entry '{s}': must be 16 bytes, got {}",
            b.len()
        )
    })
}

#[cfg(feature = "verify")]
fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(feature = "verify")]
fn verify_at(cfg: &Config, ev: &VoucherEvidence, now_s: u64) -> Outcome<()> {
    if ev.payload.version != VOUCHER_VERSION {
        return Outcome::Reject(format!(
            "unsupported voucher version: {}",
            ev.payload.version
        ));
    }
    if ev.payload.max_uses == 0 {
        return Outcome::Reject("voucher max_uses must be >= 1".into());
    }
    if cfg.revoked.contains(&ev.payload.voucher_id) {
        return Outcome::Reject("voucher has been revoked".into());
    }
    if ev.payload.expires_at != 0 && now_s >= ev.payload.expires_at {
        return Outcome::Reject("voucher has expired".into());
    }
    let body: &[u8; BODY_LEN] = ev.raw[..BODY_LEN]
        .try_into()
        .expect("invariant: 29-byte slice converts to [u8; 29]");
    let digest = signing_digest(&cfg.audience, body);
    let Ok(sig) = Signature::try_from(&ev.payload.signature[..]) else {
        return Outcome::Reject("voucher signature invalid".into());
    };
    if cfg
        .issuers
        .iter()
        .any(|vk| vk.verify_prehash(&digest, &sig).is_ok())
    {
        Outcome::Ok(())
    } else {
        Outcome::Reject("voucher signature invalid".into())
    }
}

#[cfg(feature = "verify")]
impl Authoriser for Voucher {
    fn name(&self) -> &'static str {
        NAME
    }
    fn accepts(&self, _scheme: &str) -> bool {
        true
    }
    fn config(&self, _scheme: &dyn Scheme, raw: Option<&Value>) -> Result<Cfg, String> {
        let issuer_entries = raw
            .and_then(|c| c.get("issuers"))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                "config.issuers: required array of 32-byte x-only pubkey hex strings".to_string()
            })?;
        if issuer_entries.is_empty() {
            return Err("config.issuers: must not be empty".into());
        }
        let mut issuers = Vec::with_capacity(issuer_entries.len());
        for entry in issuer_entries {
            let s = entry
                .as_str()
                .ok_or_else(|| "config.issuers: entries must be strings".to_string())?;
            let bytes = hex32_bytes("config.issuers entry", s)?;
            let vk = VerifyingKey::from_bytes(&bytes)
                .map_err(|e| format!("config.issuers entry '{s}': {e}"))?;
            issuers.push(vk);
        }

        let audience = parse_audience(raw.and_then(|c| c.get("audience")), "config.audience")?;

        let mut revoked = HashSet::new();
        if let Some(rev) = raw.and_then(|c| c.get("revoked")) {
            let arr = rev.as_array().ok_or_else(|| {
                "config.revoked: must be an array of 16-byte hex strings".to_string()
            })?;
            for entry in arr {
                let s = entry
                    .as_str()
                    .ok_or_else(|| "config.revoked: entries must be strings".to_string())?;
                revoked.insert(parse_voucher_id_hex(s)?);
            }
        }

        Ok(Box::new(Config {
            issuers,
            audience,
            revoked,
        }))
    }
    fn audience<'a>(&self, cfg: &'a dyn Any) -> &'a str {
        cfg.downcast_ref::<Config>()
            .map(|c| c.audience.as_str())
            .unwrap_or("")
    }
    fn decode_evidence<'a>(&self, rest: &'a [u8]) -> Outcome<(Evidence, &'a [u8])> {
        if rest.len() < VOUCHER_LEN {
            return Outcome::Reject(format!(
                "voucher must be {VOUCHER_LEN} bytes, got {}",
                rest.len()
            ));
        }
        let (head, tail) = rest.split_at(VOUCHER_LEN);
        let payload = match decode_voucher(head) {
            Ok(p) => p,
            Err(e) => return Outcome::Reject(e),
        };
        let raw: [u8; VOUCHER_LEN] = head
            .try_into()
            .expect("invariant: 93-byte slice converts to [u8; 93]");
        Outcome::Ok((Box::new(VoucherEvidence { payload, raw }), tail))
    }
    fn extra(&self, ev: &dyn Any) -> Vec<u8> {
        ev.downcast_ref::<VoucherEvidence>()
            .map(|e| e.raw.to_vec())
            .unwrap_or_default()
    }
    fn authorise(&self, cfg: &dyn Any, _id: &dyn Identity, ev: &dyn Any) -> Check<()> {
        let cfg = cfg
            .downcast_ref::<Config>()
            .ok_or("voucher: config is not a voucher config")?;
        let ev = ev
            .downcast_ref::<VoucherEvidence>()
            .ok_or("voucher: evidence is not a voucher")?;
        Ok(verify_at(cfg, ev, now_unix_s()))
    }
    fn nullifier(&self, _id: &dyn Identity, ev: &dyn Any) -> String {
        ev.downcast_ref::<VoucherEvidence>()
            .map(|e| hex::encode(e.payload.voucher_id))
            .unwrap_or_default()
    }
    fn max_uses(&self, _cfg: &dyn Any, _id: &dyn Identity, ev: &dyn Any) -> Option<u32> {
        ev.downcast_ref::<VoucherEvidence>()
            .map(|e| e.payload.max_uses)
    }
}

#[cfg(all(test, feature = "verify"))]
mod tests {
    use super::*;
    use crate::scheme::Peer;
    use serde_json::json;

    const ISSUER_SK_1: [u8; 32] = [0x11; 32];
    const ISSUER_SK_2: [u8; 32] = [0x22; 32];
    const VID_1: [u8; 16] = [0xaa; 16];

    fn make_cfg(raw: &Value) -> Config {
        *Voucher
            .config(&Peer, Some(raw))
            .unwrap()
            .downcast::<Config>()
            .unwrap()
    }

    fn make_ev(bytes: &[u8]) -> VoucherEvidence {
        let payload = decode_voucher(bytes).unwrap();
        VoucherEvidence {
            payload,
            raw: bytes.try_into().unwrap(),
        }
    }

    #[test]
    fn issue_and_decode_round_trip() {
        let raw = issue_voucher(&ISSUER_SK_1, "testnet", VID_1, 1_900_000_000, 3).unwrap();
        assert_eq!(raw.len(), VOUCHER_LEN);
        let decoded = decode_voucher(&raw).unwrap();
        assert_eq!(decoded.version, VOUCHER_VERSION);
        assert_eq!(decoded.voucher_id, VID_1);
        assert_eq!(decoded.expires_at, 1_900_000_000);
        assert_eq!(decoded.max_uses, 3);

        assert!(issue_voucher(&ISSUER_SK_1, "testnet", VID_1, 0, 0)
            .unwrap_err()
            .contains("max_uses must be >= 1"));
        assert!(decode_voucher(&raw[..92])
            .unwrap_err()
            .contains("must be 93 bytes"));

        let mut bad_ver = raw.clone();
        bad_ver[0] = 2;
        assert!(decode_voucher(&bad_ver)
            .unwrap_err()
            .contains("unsupported voucher version: 2"));

        let mut zero_uses = raw;
        zero_uses[25..29].copy_from_slice(&0u32.to_be_bytes());
        assert!(decode_voucher(&zero_uses)
            .unwrap_err()
            .contains("max_uses must be >= 1"));
    }

    #[test]
    fn verify_at_checks_expiry_revocation_audience_issuer_and_tampering() {
        let pk1 = issuer_pubkey_hex(&ISSUER_SK_1).unwrap();
        let pk2 = issuer_pubkey_hex(&ISSUER_SK_2).unwrap();
        assert_eq!(pk1.len(), 64);

        let raw = issue_voucher(&ISSUER_SK_1, "aud-1", VID_1, 1_000, 2).unwrap();
        let ev = make_ev(&raw);

        // Valid before expiry (with 0x-prefixed issuer key).
        let cfg = make_cfg(&json!({
            "issuers": [format!("0x{}", pk2), format!("0X{}", pk1.to_uppercase())],
            "audience": "aud-1",
        }));
        assert_eq!(verify_at(&cfg, &ev, 999), Outcome::Ok(()));

        // Expired at exact boundary and after.
        assert_eq!(
            verify_at(&cfg, &ev, 1_000),
            Outcome::Reject("voucher has expired".into())
        );
        assert_eq!(
            verify_at(&cfg, &ev, 1_001),
            Outcome::Reject("voucher has expired".into())
        );

        // expires_at == 0 never expires.
        let no_exp = issue_voucher(&ISSUER_SK_1, "aud-1", VID_1, 0, 1).unwrap();
        assert_eq!(
            verify_at(&cfg, &make_ev(&no_exp), u64::MAX),
            Outcome::Ok(())
        );

        // Revoked voucher rejected (case-insensitive and optional 0x prefix).
        let cfg_rev = make_cfg(&json!({
            "issuers": [pk1],
            "audience": "aud-1",
            "revoked": [format!("0x{}", hex::encode(VID_1).to_uppercase())],
        }));
        assert_eq!(
            verify_at(&cfg_rev, &ev, 500),
            Outcome::Reject("voucher has been revoked".into())
        );

        // Wrong audience rejected.
        let cfg_aud = make_cfg(&json!({ "issuers": [pk1], "audience": "aud-2" }));
        assert_eq!(
            verify_at(&cfg_aud, &ev, 500),
            Outcome::Reject("voucher signature invalid".into())
        );

        // Wrong issuer rejected.
        let cfg_iss = make_cfg(&json!({ "issuers": [pk2], "audience": "aud-1" }));
        assert_eq!(
            verify_at(&cfg_iss, &ev, 500),
            Outcome::Reject("voucher signature invalid".into())
        );

        // Tampered body or signature rejected.
        let mut tampered_body = raw.clone();
        tampered_body[28] = 5;
        assert_eq!(
            verify_at(&cfg, &make_ev(&tampered_body), 500),
            Outcome::Reject("voucher signature invalid".into())
        );
        let mut tampered_sig = raw;
        tampered_sig[92] ^= 0x01;
        assert_eq!(
            verify_at(&cfg, &make_ev(&tampered_sig), 500),
            Outcome::Reject("voucher signature invalid".into())
        );
    }

    #[test]
    fn config_validates_issuers_and_revoked() {
        let pk1 = issuer_pubkey_hex(&ISSUER_SK_1).unwrap();
        assert!(Voucher
            .config(&Peer, None)
            .unwrap_err()
            .contains("config.issuers"));
        assert!(Voucher
            .config(&Peer, Some(&json!({ "issuers": [] })))
            .unwrap_err()
            .contains("must not be empty"));
        assert!(Voucher
            .config(&Peer, Some(&json!({ "issuers": ["1234"] })))
            .unwrap_err()
            .contains("32 bytes"));
        assert!(Voucher
            .config(&Peer, Some(&json!({ "issuers": ["ff".repeat(32)] })))
            .unwrap_err()
            .contains("config.issuers entry"));
        assert!(Voucher
            .config(&Peer, Some(&json!({ "issuers": [pk1], "revoked": "bad" })))
            .unwrap_err()
            .contains("config.revoked"));
        assert!(Voucher
            .config(
                &Peer,
                Some(&json!({ "issuers": [pk1], "revoked": ["aabb"] }))
            )
            .unwrap_err()
            .contains("16 bytes"));
    }
}

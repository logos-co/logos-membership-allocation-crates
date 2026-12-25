pub mod pow_claim;

use auth_vector::{args_object_cow, strip_0x, Binding, Claimant};
use serde_json::Value;

pub use pow_claim::PowClaimant;

use crate::authoriser::voucher::{decode_voucher, NAME as VOUCHER};
use crate::scheme::keycard::NAME as KEYCARD;

pub struct AllowlistClaimant;

impl Claimant for AllowlistClaimant {
    fn authoriser(&self) -> &'static str {
        "allowlist"
    }
    fn accepts(&self, _scheme: &str) -> bool {
        true
    }
    fn gather(&self, _b: &Binding, _args: Option<&Value>) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
    fn extra(&self, _evidence: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

pub struct AnyClaimant;

impl Claimant for AnyClaimant {
    fn authoriser(&self) -> &'static str {
        "any"
    }
    fn accepts(&self, _scheme: &str) -> bool {
        true
    }
    fn gather(&self, _b: &Binding, _args: Option<&Value>) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
    fn extra(&self, _evidence: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

pub struct AttestationClaimant;

impl Claimant for AttestationClaimant {
    fn authoriser(&self) -> &'static str {
        "attestation"
    }
    fn accepts(&self, scheme: &str) -> bool {
        scheme == KEYCARD
    }
    fn gather(&self, _b: &Binding, _args: Option<&Value>) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
    fn extra(&self, _evidence: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

pub struct VoucherClaimant;

impl Claimant for VoucherClaimant {
    fn authoriser(&self) -> &'static str {
        VOUCHER
    }
    fn accepts(&self, _scheme: &str) -> bool {
        true
    }
    fn gather(&self, _b: &Binding, args: Option<&Value>) -> Result<Vec<u8>, String> {
        let obj = args_object_cow(args)?
            .ok_or_else(|| "args.voucher_hex: required 93-byte hex string".to_string())?;
        let raw_hex = obj
            .get("voucher_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "args.voucher_hex: required 93-byte hex string".to_string())?;
        let bytes =
            hex::decode(strip_0x(raw_hex.trim())).map_err(|e| format!("args.voucher_hex: {e}"))?;
        decode_voucher(&bytes).map_err(|e| format!("args.voucher_hex: {e}"))?;
        Ok(bytes)
    }
    fn extra(&self, evidence: &[u8]) -> Vec<u8> {
        evidence.to_vec()
    }
}

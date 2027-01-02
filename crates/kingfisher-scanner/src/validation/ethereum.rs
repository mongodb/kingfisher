//! Deterministic, network-free validation of Ethereum key material.

use kingfisher_core::{ValidationOutcome, hex};
use kingfisher_rules::EthereumValidation;
use zeroize::{Zeroize, Zeroizing};

use super::crypto_hash::hmac_sha512;

const DEFAULT_DERIVATION_PATH: &str = "m/44'/60'/0'/0/0";
const DEFAULT_DERIVATION_INDICES: [u32; 5] =
    [44 | 0x8000_0000, 60 | 0x8000_0000, 0x8000_0000, 0, 0];

// Pure-Rust Keccak-256 (Ethereum / original Keccak padding 0x01, rate = 136 bytes).
fn keccak256(data: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const PILN: [usize; 24] =
        [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
    const ROTC: [u32; 24] =
        [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];

    fn keccak_f1600(state: &mut [u64; 25]) {
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in (0..25).step_by(5) {
                    state[x + y] ^= d;
                }
            }
            let mut t = state[1];
            for i in 0..24 {
                let j = PILN[i];
                let tmp = state[j];
                state[j] = t.rotate_left(ROTC[i]);
                t = tmp;
            }
            for y in (0..25).step_by(5) {
                let row = [state[y], state[y + 1], state[y + 2], state[y + 3], state[y + 4]];
                for x in 0..5 {
                    state[y + x] ^= (!row[(x + 1) % 5]) & row[(x + 2) % 5];
                }
            }
            state[0] ^= rc;
        }
    }

    let mut state = [0u64; 25];
    let (chunks, rem) = data.as_chunks::<136>();
    for chunk in chunks {
        for (i, lane) in chunk.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*lane);
        }
        keccak_f1600(&mut state);
    }

    let mut block = [0u8; 136];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01;
    block[135] ^= 0x80;
    for (i, lane) in block.as_chunks::<8>().0.iter().enumerate() {
        state[i] ^= u64::from_le_bytes(*lane);
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// Minimal 256-bit little-endian limb arithmetic for secp256k1 (y^2 = x^3 + 7 mod P) and BIP-32.
type U256 = [u64; 4];

const ZERO: U256 = [0, 0, 0, 0];
const ONE: U256 = [1, 0, 0, 0];
const SEVEN: U256 = [7, 0, 0, 0];
const P: U256 =
    [0xffff_fffe_ffff_fc2f, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff];
const P_MINUS_2: U256 =
    [0xffff_fffe_ffff_fc2d, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff];
const P_PLUS_1_DIV_4: U256 =
    [0xffff_ffff_bfff_ff0c, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0x3fff_ffff_ffff_ffff];
const P_REDUCE: u128 = 0x1_0000_03d1; // 2^256 - P
const N: U256 =
    [0xbfd2_5e8c_d036_4141, 0xbaae_dce6_af48_a03b, 0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff];
const GX: U256 =
    [0x59f2_815b_16f8_1798, 0x029b_fcdb_2dce_28d9, 0x55a0_6295_ce87_0b07, 0x79be_667e_f9dc_bbac];
const GY: U256 =
    [0x9c47_d08f_fb10_d4b8, 0xfd17_b448_a685_5419, 0x5da4_fbfc_0e11_08a8, 0x483a_da77_26a3_c465];

#[derive(Clone, Copy)]
struct AffinePoint {
    x: U256,
    y: U256,
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

fn u256_from_be(bytes: &[u8; 32]) -> U256 {
    [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

fn u256_to_be(v: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&v[3].to_be_bytes());
    out[8..16].copy_from_slice(&v[2].to_be_bytes());
    out[16..24].copy_from_slice(&v[1].to_be_bytes());
    out[24..32].copy_from_slice(&v[0].to_be_bytes());
    out
}

fn u256_ge(a: U256, b: U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u256_add_raw(a: U256, b: U256) -> (U256, u64) {
    let mut out = ZERO;
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

fn u256_sub_raw(a: U256, b: U256) -> U256 {
    let mut out = ZERO;
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    out
}

fn mod_add(a: U256, b: U256, m: U256) -> U256 {
    let (sum, carry) = u256_add_raw(a, b);
    if carry != 0 || u256_ge(sum, m) { u256_sub_raw(sum, m) } else { sum }
}

fn fe_add(a: U256, b: U256) -> U256 {
    mod_add(a, b, P)
}

fn fe_sub(a: U256, b: U256) -> U256 {
    if u256_ge(a, b) { u256_sub_raw(a, b) } else { u256_sub_raw(u256_add_raw(a, P).0, b) }
}

fn fe_mul(a: U256, b: U256) -> U256 {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = (prod[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    // Reduce 512-bit product modulo P using 2^256 == P_REDUCE (mod P).
    let mut res = ZERO;
    let mut carry = 0u128;
    for i in 0..4 {
        let acc = (prod[i] as u128) + (prod[i + 4] as u128) * P_REDUCE + carry;
        res[i] = acc as u64;
        carry = acc >> 64;
    }

    let mut rem = carry * P_REDUCE;
    for limb in &mut res {
        let acc = (*limb as u128) + rem;
        *limb = acc as u64;
        rem = acc >> 64;
    }
    if rem != 0 {
        let mut c = rem * P_REDUCE;
        for limb in &mut res {
            let acc = (*limb as u128) + c;
            *limb = acc as u64;
            c = acc >> 64;
        }
    }

    if u256_ge(res, P) { u256_sub_raw(res, P) } else { res }
}

fn fe_sq(a: U256) -> U256 {
    fe_mul(a, a)
}

fn fe_pow(mut base: U256, exp: U256) -> U256 {
    let mut acc = ONE;
    for word in exp {
        for bit in 0..64 {
            if (word >> bit) & 1 == 1 {
                acc = fe_mul(acc, base);
            }
            base = fe_sq(base);
        }
    }
    acc
}

fn point_double(p: JacobianPoint) -> JacobianPoint {
    if p.z == ZERO || p.y == ZERO {
        return JacobianPoint { x: ZERO, y: ONE, z: ZERO };
    }
    let y2 = fe_sq(p.y);
    let xy2 = fe_mul(p.x, y2);
    let s2 = fe_add(xy2, xy2);
    let s = fe_add(s2, s2); // 4 * X * Y^2
    let x2 = fe_sq(p.x);
    let m = fe_add(fe_add(x2, x2), x2); // 3 * X^2 (a = 0)
    let x3 = fe_sub(fe_sq(m), fe_add(s, s));
    let y4 = fe_sq(y2);
    let y4_2 = fe_add(y4, y4);
    let y4_4 = fe_add(y4_2, y4_2);
    let y4_8 = fe_add(y4_4, y4_4);
    let y3 = fe_sub(fe_mul(m, fe_sub(s, x3)), y4_8);
    let yz = fe_mul(p.y, p.z);
    let z3 = fe_add(yz, yz);
    JacobianPoint { x: x3, y: y3, z: z3 }
}

fn point_add_affine(p: JacobianPoint, q: AffinePoint) -> JacobianPoint {
    if p.z == ZERO {
        return JacobianPoint { x: q.x, y: q.y, z: ONE };
    }
    let z1z1 = fe_sq(p.z);
    let u2 = fe_mul(q.x, z1z1);
    let s2 = fe_mul(q.y, fe_mul(p.z, z1z1));
    if p.x == u2 {
        return if p.y == s2 {
            point_double(p)
        } else {
            JacobianPoint { x: ZERO, y: ONE, z: ZERO }
        };
    }
    let h = fe_sub(u2, p.x);
    let hh = fe_sq(h);
    let hhh = fe_mul(h, hh);
    let r = fe_sub(s2, p.y);
    let v = fe_mul(p.x, hh);
    let x3 = fe_sub(fe_sub(fe_sq(r), hhh), fe_add(v, v));
    let y3 = fe_sub(fe_mul(r, fe_sub(v, x3)), fe_mul(p.y, hhh));
    let z3 = fe_mul(p.z, h);
    JacobianPoint { x: x3, y: y3, z: z3 }
}

fn scalar_mul_base(scalar: U256) -> Option<AffinePoint> {
    if scalar == ZERO || u256_ge(scalar, N) {
        return None;
    }
    let g = AffinePoint { x: GX, y: GY };
    let mut acc = JacobianPoint { x: ZERO, y: ONE, z: ZERO };
    for word in scalar.into_iter().rev() {
        for bit in (0..64).rev() {
            acc = point_double(acc);
            if (word >> bit) & 1 == 1 {
                acc = point_add_affine(acc, g);
            }
        }
    }
    if acc.z == ZERO {
        return None;
    }
    let z_inv = fe_pow(acc.z, P_MINUS_2);
    let z_inv2 = fe_sq(z_inv);
    let z_inv3 = fe_mul(z_inv2, z_inv);
    Some(AffinePoint { x: fe_mul(acc.x, z_inv2), y: fe_mul(acc.y, z_inv3) })
}

fn point_on_curve(x: U256, y: U256) -> bool {
    !u256_ge(x, P) && !u256_ge(y, P) && fe_sq(y) == fe_add(fe_mul(fe_sq(x), x), SEVEN)
}

fn decompress_point(prefix: u8, x_bytes: &[u8; 32]) -> Option<AffinePoint> {
    let want_odd = match prefix {
        0x02 => false,
        0x03 => true,
        _ => return None,
    };
    let x = u256_from_be(x_bytes);
    if u256_ge(x, P) {
        return None;
    }
    let rhs = fe_add(fe_mul(fe_sq(x), x), SEVEN);
    let mut y = fe_pow(rhs, P_PLUS_1_DIV_4);
    if fe_sq(y) != rhs {
        return None;
    }
    if ((y[0] & 1) == 1) != want_odd {
        y = fe_sub(ZERO, y);
    }
    Some(AffinePoint { x, y })
}

fn compressed_sec1(point: AffinePoint) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = if (point.y[0] & 1) == 1 { 0x03 } else { 0x02 };
    out[1..].copy_from_slice(&u256_to_be(point.x));
    out
}

fn derive_bip32_key(seed: &[u8], indices: &[u32]) -> Option<Zeroizing<[u8; 32]>> {
    let mut digest = Zeroizing::new(hmac_sha512(b"Bitcoin seed", seed));
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest[..32]);
    chain.copy_from_slice(&digest[32..]);
    digest.as_mut().zeroize();

    let mut scalar = u256_from_be(&key);
    if scalar == ZERO || u256_ge(scalar, N) {
        return None;
    }

    for &index in indices {
        let mut data = Zeroizing::new([0u8; 37]);
        if index & 0x8000_0000 != 0 {
            data[0] = 0x00;
            data[1..33].copy_from_slice(key.as_ref());
        } else {
            let pubkey = scalar_mul_base(scalar)?;
            data[..33].copy_from_slice(&compressed_sec1(pubkey));
        }
        data[33..37].copy_from_slice(&index.to_be_bytes());

        let mut child_digest = Zeroizing::new(hmac_sha512(chain.as_ref(), data.as_ref()));
        data.as_mut().zeroize();

        let il = u256_from_be(child_digest[..32].try_into().ok()?);
        if u256_ge(il, N) {
            return None;
        }
        scalar = mod_add(il, scalar, N);
        if scalar == ZERO {
            return None;
        }
        *key = u256_to_be(scalar);
        chain.copy_from_slice(&child_digest[32..]);
        child_digest.as_mut().zeroize();
    }

    Some(key)
}

/// Secret-free result from local Ethereum validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EthereumValidationOutcome {
    pub outcome: ValidationOutcome,
    pub body: String,
}

const INVALID_MATERIAL_BODY: &str = r#"{"validation":"invalid_key_material"}"#;

fn format_derived_address_evidence(
    derived_address: &str,
    key_type: &str,
    is_mnemonic: bool,
) -> String {
    if is_mnemonic {
        format!(
            r#"{{"validation":"cryptographically_valid_key_material","derived_address":"{derived_address}","derivation":"local","key_type":"{key_type}","bip39_passphrase_assumption":"empty","derivation_path":"{DEFAULT_DERIVATION_PATH}","derived_address_status":"candidate"}}"#
        )
    } else {
        format!(
            r#"{{"validation":"cryptographically_valid_key_material","derived_address":"{derived_address}","derivation":"local","key_type":"{key_type}"}}"#
        )
    }
}

fn opt_str_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<Option<&'a str>> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Some(None),
        Some(serde_json::Value::String(s)) => Some(Some(s.as_str())),
        Some(_) => None,
    }
}

/// Parse key material and derive its EIP-55 address without network access.
pub fn validate(kind: EthereumValidation, token: &str) -> EthereumValidationOutcome {
    match kind {
        EthereumValidation::PrivateKey => validate_private_key(token),
        EthereumValidation::PublicKey => validate_public_key(token),
        EthereumValidation::Mnemonic => validate_mnemonic(token),
    }
}

/// Reconstruct an allowlisted, secret-free response for reports.
pub fn sanitized_report_body(
    kind: EthereumValidation,
    outcome: ValidationOutcome,
    body: &str,
) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_slice(body.as_bytes()).ok()?;
    let obj = parsed.as_object()?;
    match outcome {
        ValidationOutcome::LocallyDerived => {
            for key in obj.keys() {
                if !matches!(
                    key.as_str(),
                    "validation"
                        | "derived_address"
                        | "derivation"
                        | "key_type"
                        | "bip39_passphrase_assumption"
                        | "derivation_path"
                        | "derived_address_status"
                ) {
                    return None;
                }
            }
            let validation = obj.get("validation")?.as_str()?;
            let derived_address = obj.get("derived_address")?.as_str()?;
            let derivation = obj.get("derivation")?.as_str()?;
            let key_type = obj.get("key_type")?.as_str()?;
            let bip39_passphrase_assumption = opt_str_field(obj, "bip39_passphrase_assumption")?;
            let derivation_path = opt_str_field(obj, "derivation_path")?;
            let derived_address_status = opt_str_field(obj, "derived_address_status")?;

            let expected_key_type = match kind {
                EthereumValidation::PrivateKey => "secp256k1_private_key",
                EthereumValidation::PublicKey => "secp256k1_public_key",
                EthereumValidation::Mnemonic => "bip39_mnemonic",
            };
            if validation != "cryptographically_valid_key_material"
                || derivation != "local"
                || key_type != expected_key_type
                || !is_checksummed_address(derived_address)
            {
                return None;
            }

            let is_mnemonic = matches!(kind, EthereumValidation::Mnemonic);
            let metadata_is_valid = if is_mnemonic {
                bip39_passphrase_assumption == Some("empty")
                    && derivation_path == Some(DEFAULT_DERIVATION_PATH)
                    && derived_address_status == Some("candidate")
            } else {
                bip39_passphrase_assumption.is_none()
                    && derivation_path.is_none()
                    && derived_address_status.is_none()
            };
            metadata_is_valid
                .then(|| format_derived_address_evidence(derived_address, key_type, is_mnemonic))
        }
        ValidationOutcome::InvalidMaterial => {
            if obj.len() != 1 {
                return None;
            }
            let validation = obj.get("validation")?.as_str()?;
            (validation == "invalid_key_material").then(|| INVALID_MATERIAL_BODY.to_string())
        }
        _ => None,
    }
}

fn validate_private_key(token: &str) -> EthereumValidationOutcome {
    parse_private_key(token).map_or_else(invalid_key_material, |pubkey| {
        valid_outcome(address_from_public_key(pubkey), "secp256k1_private_key", false)
    })
}

fn validate_public_key(token: &str) -> EthereumValidationOutcome {
    parse_public_key(token).map_or_else(invalid_key_material, |pubkey| {
        valid_outcome(address_from_public_key(pubkey), "secp256k1_public_key", false)
    })
}

fn validate_mnemonic(token: &str) -> EthereumValidationOutcome {
    let Some(mut seed) = kingfisher_rules::bip39::english_mnemonic_to_seed(token, "") else {
        return invalid_key_material();
    };

    let derived = derive_bip32_key(seed.as_slice(), &DEFAULT_DERIVATION_INDICES)
        .and_then(|key| scalar_mul_base(u256_from_be(&key)));
    seed.as_mut().zeroize();

    derived.map_or_else(invalid_key_material, |pubkey| {
        valid_outcome(address_from_public_key(pubkey), "bip39_mnemonic", true)
    })
}

fn parse_private_key(token: &str) -> Option<AffinePoint> {
    let encoded = strip_hex_prefix(token.trim());
    if encoded.len() != 64 {
        return None;
    }
    let mut bytes = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(encoded, bytes.as_mut()).ok()?;
    scalar_mul_base(u256_from_be(&bytes))
}

fn parse_public_key(token: &str) -> Option<AffinePoint> {
    let encoded = strip_hex_prefix(token.trim());
    match encoded.len() {
        128 => {
            let mut xy = [0_u8; 64];
            hex::decode_to_slice(encoded, &mut xy).ok()?;
            let x = u256_from_be(xy[..32].try_into().ok()?);
            let y = u256_from_be(xy[32..].try_into().ok()?);
            point_on_curve(x, y).then_some(AffinePoint { x, y })
        }
        66 if matches!(encoded.get(..2), Some("02" | "03")) => {
            let mut bytes = [0_u8; 33];
            hex::decode_to_slice(encoded, &mut bytes).ok()?;
            decompress_point(bytes[0], bytes[1..].try_into().ok()?)
        }
        130 if encoded.starts_with("04") => {
            let mut bytes = [0_u8; 65];
            hex::decode_to_slice(encoded, &mut bytes).ok()?;
            let x = u256_from_be(bytes[1..33].try_into().ok()?);
            let y = u256_from_be(bytes[33..].try_into().ok()?);
            point_on_curve(x, y).then_some(AffinePoint { x, y })
        }
        _ => None,
    }
}

fn strip_hex_prefix(value: &str) -> &str {
    value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value)
}

fn address_from_public_key(key: AffinePoint) -> String {
    let mut xy = [0u8; 64];
    xy[..32].copy_from_slice(&u256_to_be(key.x));
    xy[32..].copy_from_slice(&u256_to_be(key.y));
    let digest = keccak256(&xy);
    checksum_address(&digest[12..])
}

fn checksum_address(address: &[u8]) -> String {
    debug_assert_eq!(address.len(), 20);
    let lower = hex::encode(address);
    let hash = keccak256(lower.as_bytes());
    let mut result = String::with_capacity(42);
    result.push_str("0x");
    for (index, byte) in lower.bytes().enumerate() {
        let nibble = if index % 2 == 0 { hash[index / 2] >> 4 } else { hash[index / 2] & 0x0f };
        if byte.is_ascii_alphabetic() && nibble >= 8 {
            result.push((byte as char).to_ascii_uppercase());
        } else {
            result.push(byte as char);
        }
    }
    result
}

fn is_checksummed_address(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("0x") else {
        return false;
    };
    if encoded.len() != 40 {
        return false;
    }
    let Ok(bytes) = hex::decode(encoded) else {
        return false;
    };
    checksum_address(&bytes) == value
}

fn valid_outcome(
    derived_address: String,
    key_type: &str,
    is_mnemonic: bool,
) -> EthereumValidationOutcome {
    EthereumValidationOutcome {
        outcome: ValidationOutcome::LocallyDerived,
        body: format_derived_address_evidence(&derived_address, key_type, is_mnemonic),
    }
}

fn invalid_key_material() -> EthereumValidationOutcome {
    EthereumValidationOutcome {
        outcome: ValidationOutcome::InvalidMaterial,
        body: INVALID_MATERIAL_BODY.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANVIL_PRIVATE_KEY: &str =
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const ANVIL_MNEMONIC: &str = "test test test test test test test test test test test junk";
    const ANVIL_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    #[test]
    fn private_key_derives_expected_address_without_echoing_secret() {
        let outcome = validate(EthereumValidation::PrivateKey, ANVIL_PRIVATE_KEY);
        assert_valid_address(&outcome, ANVIL_ADDRESS);
        assert!(!outcome.body.contains(ANVIL_PRIVATE_KEY));
    }

    #[test]
    fn public_key_encodings_derive_the_expected_address() {
        for key in [
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "0x0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        ] {
            assert_valid_address(
                &validate(EthereumValidation::PublicKey, key),
                "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
            );
        }
    }

    #[test]
    fn invalid_scalars_and_curve_points_are_rejected() {
        for (kind, invalid) in [
            (EthereumValidation::PrivateKey, "0".repeat(64)),
            (EthereumValidation::PrivateKey, "f".repeat(64)),
            (EthereumValidation::PublicKey, format!("02{}", "f".repeat(64))),
            (EthereumValidation::PublicKey, format!("04{}", "0".repeat(128))),
        ] {
            let outcome = validate(kind, &invalid);
            assert_eq!(outcome.outcome, ValidationOutcome::InvalidMaterial);
            assert!(!outcome.body.contains(&invalid));
        }
    }

    #[test]
    fn mnemonic_derivation_records_its_assumptions() {
        let outcome = validate(EthereumValidation::Mnemonic, ANVIL_MNEMONIC);
        assert_valid_address(&outcome, ANVIL_ADDRESS);
        let body: serde_json::Value = serde_json::from_str(&outcome.body).unwrap();
        assert_eq!(body["derivation_path"], DEFAULT_DERIVATION_PATH);
        assert_eq!(body["bip39_passphrase_assumption"], "empty");
        assert_eq!(body["derived_address_status"], "candidate");
        assert!(!outcome.body.contains(ANVIL_MNEMONIC));
    }

    #[test]
    fn report_evidence_is_strictly_allowlisted() {
        let outcome = validate(EthereumValidation::PrivateKey, ANVIL_PRIVATE_KEY);
        assert_eq!(
            sanitized_report_body(
                EthereumValidation::PrivateKey,
                ValidationOutcome::LocallyDerived,
                &outcome.body,
            ),
            Some(outcome.body.clone())
        );
        let mut unsafe_body: serde_json::Value = serde_json::from_str(&outcome.body).unwrap();
        unsafe_body["private_key"] = serde_json::Value::String(ANVIL_PRIVATE_KEY.to_string());
        assert!(
            sanitized_report_body(
                EthereumValidation::PrivateKey,
                ValidationOutcome::LocallyDerived,
                &unsafe_body.to_string(),
            )
            .is_none()
        );
    }

    #[test]
    fn secp256k1_edge_cases_and_bip32_test_vector_1() {
        // Generator G (k = 1) has even Y (02); -G (k = N - 1) has same X with odd Y (03).
        let neg_g = validate(
            EthereumValidation::PrivateKey,
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        );
        let neg_g_compressed = validate(
            EthereumValidation::PublicKey,
            "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        );
        assert_valid_address(&neg_g, "0x80C0dbf239224071c59dD8970ab9d542E3414aB2");
        assert_valid_address(&neg_g_compressed, "0x80C0dbf239224071c59dD8970ab9d542E3414aB2");

        // Exact curve order N is invalid as a private key.
        let order_n = validate(
            EthereumValidation::PrivateKey,
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        );
        assert_eq!(order_n.outcome, ValidationOutcome::InvalidMaterial);

        // Off-curve point (Gx, Gy + 1) and x >= P must be rejected.
        let off_curve = validate(
            EthereumValidation::PublicKey,
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b9",
        );
        assert_eq!(off_curve.outcome, ValidationOutcome::InvalidMaterial);

        // BIP-32 official Test Vector 1: seed 000102030405060708090a0b0c0d0e0f
        // Chain m/0'/1/2'/2/1000000000 private key:
        // 471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let derived =
            derive_bip32_key(&seed, &[0x8000_0000, 1, 2 | 0x8000_0000, 2, 1_000_000_000]).unwrap();
        assert_eq!(
            hex::encode(*derived),
            "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8"
        );
    }

    fn assert_valid_address(outcome: &EthereumValidationOutcome, expected: &str) {
        assert_eq!(outcome.outcome, ValidationOutcome::LocallyDerived);
        let body: serde_json::Value = serde_json::from_str(&outcome.body).unwrap();
        assert_eq!(body["derived_address"], expected);
    }
}

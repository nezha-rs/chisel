use base64::{Engine as _, engine::general_purpose};
#[cfg(feature = "server")]
use num_bigint::BigUint;
#[cfg(feature = "server")]
use p256::SecretKey;
#[cfg(feature = "server")]
use p256::elliptic_curve::sec1::ToEncodedPoint;
#[cfg(feature = "server")]
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2::{Digest, Sha256};
#[cfg(feature = "server")]
use std::fs;
#[cfg(feature = "server")]
use std::path::Path;

pub const CHISEL_KEY_PREFIX: &str = "ck-";
#[cfg(feature = "server")]
pub const DETERMINISTIC_RAND_ITERATIONS: usize = 2048;

#[cfg(feature = "server")]
const P256_ORDER_BYTES: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

pub fn fingerprint_sec1_public_key(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    general_purpose::STANDARD.encode(digest)
}

pub fn fingerprint_ssh_public_key(public_key_blob: &[u8]) -> String {
    let digest = Sha256::digest(public_key_blob);
    general_purpose::STANDARD.encode(digest)
}

pub fn legacy_md5_fingerprint(public_key_blob: &[u8]) -> String {
    let digest = md5::compute(public_key_blob);
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn verify_fingerprint(public_key_blob: &[u8], expected: &str) -> anyhow::Result<String> {
    let got = fingerprint_ssh_public_key(public_key_blob);
    match general_purpose::STANDARD.decode(expected) {
        Ok(_) => {
            if got == expected {
                Ok(got)
            } else {
                anyhow::bail!("Invalid fingerprint ({got})")
            }
        }
        Err(base64::DecodeError::InvalidByte(_, b':')) => {
            let legacy = legacy_md5_fingerprint(public_key_blob);
            if legacy.starts_with(expected) {
                Ok(got)
            } else {
                anyhow::bail!("Invalid fingerprint ({legacy})")
            }
        }
        Err(err) => anyhow::bail!("Error decoding fingerprint: {err}"),
    }
}

#[cfg(feature = "server")]
pub fn fingerprint_secret_key(secret: &SecretKey) -> String {
    fingerprint_ssh_public_key(&ecdsa_p256_ssh_public_key_blob(secret))
}

#[cfg(feature = "server")]
pub fn is_chisel_key(input: &[u8]) -> bool {
    input.starts_with(CHISEL_KEY_PREFIX.as_bytes())
}

#[cfg(feature = "server")]
pub fn seed_to_secret_key(seed: &str) -> anyhow::Result<SecretKey> {
    let mut rng = DeterministicReader::new(seed.as_bytes());
    let mut bytes = [0u8; 40];
    rng.read_exact(&mut bytes);
    let order = BigUint::from_bytes_be(&P256_ORDER_BYTES);
    let scalar =
        (BigUint::from_bytes_be(&bytes) % (&order - BigUint::from(1u8))) + BigUint::from(1u8);
    let mut scalar_bytes = scalar.to_bytes_be();
    if scalar_bytes.len() > 32 {
        anyhow::bail!("P-256 scalar is too large");
    }
    let mut out = [0u8; 32];
    out[32 - scalar_bytes.len()..].copy_from_slice(&scalar_bytes);
    scalar_bytes.fill(0);
    SecretKey::from_slice(&out).map_err(Into::into)
}

#[cfg(feature = "server")]
pub fn secret_key_to_chisel_key(secret: &SecretKey) -> anyhow::Result<String> {
    let der = secret.to_sec1_der()?;
    Ok(format!(
        "{}{}",
        CHISEL_KEY_PREFIX,
        general_purpose::STANDARD_NO_PAD.encode(&*der)
    ))
}

#[cfg(feature = "server")]
pub fn secret_key_to_pem(secret: &SecretKey) -> anyhow::Result<String> {
    Ok(secret.to_sec1_pem(sec1::LineEnding::LF)?.to_string())
}

#[cfg(feature = "server")]
pub fn secret_key_to_pkcs8_pem(secret: &SecretKey) -> anyhow::Result<String> {
    Ok(secret
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)?
        .to_string())
}

#[cfg(feature = "server")]
pub fn generate_chisel_key(seed: &str) -> anyhow::Result<String> {
    secret_key_to_chisel_key(&seed_to_secret_key(seed)?)
}

#[cfg(feature = "server")]
pub fn write_chisel_key_file(path: &str, seed: &str) -> anyhow::Result<()> {
    let chisel_key = generate_chisel_key(seed)?;
    if path == "-" {
        print!("{chisel_key}");
        return Ok(());
    }
    fs::write(path, chisel_key)?;
    Ok(())
}

#[cfg(feature = "server")]
pub fn secret_key_from_keyfile_or_inline(input: &str) -> anyhow::Result<SecretKey> {
    let data = if is_chisel_key(input.as_bytes()) {
        input.as_bytes().to_vec()
    } else {
        fs::read(Path::new(input))?
    };
    if is_chisel_key(&data) {
        chisel_key_to_secret_key(trim_ascii_whitespace(&data))
    } else {
        let pem = std::str::from_utf8(&data)?;
        SecretKey::from_sec1_pem(pem)
            .or_else(|_| SecretKey::from_pkcs8_pem(pem))
            .map_err(Into::into)
    }
}

#[cfg(feature = "server")]
pub fn chisel_key_to_secret_key(input: &[u8]) -> anyhow::Result<SecretKey> {
    if !is_chisel_key(input) {
        anyhow::bail!("missing chisel key prefix");
    }
    let encoded = &input[CHISEL_KEY_PREFIX.len()..];
    let der = general_purpose::STANDARD_NO_PAD.decode(encoded)?;
    SecretKey::from_sec1_der(&der).map_err(Into::into)
}

#[cfg(feature = "server")]
fn trim_ascii_whitespace(input: &[u8]) -> &[u8] {
    let start = input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(input.len());
    let end = input
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|idx| idx + 1)
        .unwrap_or(start);
    &input[start..end]
}

#[cfg(feature = "server")]
pub fn ecdsa_p256_ssh_public_key_blob(secret: &SecretKey) -> Vec<u8> {
    let mut blob = Vec::new();
    let public = secret.public_key();
    let point = public.to_encoded_point(false);
    encode_ssh_string(&mut blob, b"ecdsa-sha2-nistp256");
    encode_ssh_string(&mut blob, b"nistp256");
    encode_ssh_string(&mut blob, point.as_bytes());
    blob
}

#[cfg(feature = "server")]
fn encode_ssh_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

#[cfg(feature = "server")]
#[derive(Debug, Clone)]
pub struct DeterministicReader {
    next: Vec<u8>,
    out: Vec<u8>,
}

#[cfg(feature = "server")]
impl DeterministicReader {
    pub fn new(seed: &[u8]) -> Self {
        let mut next = seed.to_vec();
        let mut out = Vec::new();
        for _ in 0..DETERMINISTIC_RAND_ITERATIONS {
            let (n, o) = hash_halves(&next);
            next = n;
            out = o;
        }
        Self { next, out }
    }

    pub fn read_exact(&mut self, buf: &mut [u8]) {
        let mut written = 0;
        while written < buf.len() {
            let (next, out) = hash_halves(&self.next);
            let n = (buf.len() - written).min(out.len());
            buf[written..written + n].copy_from_slice(&out[..n]);
            written += n;
            self.next = next;
            self.out = out;
        }
    }
}

#[cfg(feature = "server")]
fn hash_halves(input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let digest = sha2::Sha512::digest(input);
    (digest[..32].to_vec(), digest[32..].to_vec())
}

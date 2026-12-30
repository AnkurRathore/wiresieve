use sha2::{Digest, Sha256};

/// Checks if a TLS 16-bit ID is a GREASE value
#[inline(always)]
pub fn is_greese(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0xff))
}

///Helper function to hash a string with SHA-256 and return the first 12 hex characters
fn sha256_12(input: &str) -> String {
    if input.is_empty() {
        return "0".repeat(12).to_string();
    }

    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)[..12].to_string()

    format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            result[0], result[1], result[2], result[3], result[4], result[5]
        )
}

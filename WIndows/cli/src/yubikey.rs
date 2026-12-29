//! The YubiKey as the hardware factor of the database password. The device
//! itself is reached through the security provider plugin `factor_yubikey`
//! (OATH entry with touch, or an OTP slot); here only the backup secret's
//! text form.

use anyhow::{Result, bail};

pub const SECRET_LEN: usize = 20;
/// Name of the OATH entry the plugin creates.
pub const OATH_NAME: &str = "MistARCs";

/// A backup secret as typed (hex, spaces and dashes allowed).
pub fn parse_secret(text: &str) -> Result<[u8; SECRET_LEN]> {
    let hex: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if hex.len() != SECRET_LEN * 2 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("the backup secret is 40 hex digits");
    }
    let mut out = [0u8; SECRET_LEN];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("checked");
    }
    Ok(out)
}

/// The secret in groups of four hex digits, for writing down.
pub fn format_secret(secret: &[u8]) -> String {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_text_roundtrip() {
        let s: [u8; 20] = std::array::from_fn(|i| i as u8 * 13);
        let text = format_secret(&s);
        assert_eq!(parse_secret(&text).unwrap(), s);
        assert_eq!(parse_secret(&text.replace(' ', "-")).unwrap(), s);
        assert_eq!(parse_secret(&text.replace(' ', "")).unwrap(), s);
        assert!(parse_secret("abcd").is_err());
    }
}

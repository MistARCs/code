//! Security provider: a YubiKey as the hardware part of the database
//! password. The plugin speaks the YubiKey's protocols itself; the host only
//! passes APDUs to the card (`needs: smartcard`, held exclusively per
//! operation), so the plugin can run as WASM and reaches nothing else.
//!
//! Two places on the key:
//! - OATH (default): an entry "MistARCs" in the OATH application (the one
//!   that makes TOTP codes), HMAC-SHA256, touch required; the key blinks and
//!   waits for the touch. Challenge: the first 32 bytes.
//! - An OTP slot (option `slot = 1|2`): HMAC-SHA1 challenge-response over
//!   the full 64-byte challenge. Over the smart card interface a YubiKey
//!   refuses a touch-protected OTP slot at once (seen on firmware 5.4.3), so
//!   the slot is programmed without touch and without "HMAC_LT64".
//!
//! Nothing that exists is ever overwritten: an OATH entry of that name or a
//! slot in use makes `enroll` refuse.

use hmac::{Hmac, Mac};
use mistarcs_plugin_sdk::*;

const SECRET_LEN: usize = 20;
const OATH_NAME: &str = "MistARCs";
const READER: &str = "Yubi";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
    Oath,
    Slot(u8),
}

struct YubiKey {
    host: Host,
    place: Place,
}

// ---------------------------------------------------------------------------
// software twin (backup secret)

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// The part of the challenge each place uses.
fn part(place: Place, challenge: &[u8]) -> Result<&[u8]> {
    let n = if place == Place::Oath { 32 } else { 64 };
    challenge.get(..n).ok_or_else(|| Error::msg(format!("the challenge must have at least {n} bytes")))
}

// ---------------------------------------------------------------------------
// APDUs

/// Sends an APDU; collects chained answers (61xx); returns data + status word.
fn raw(card: &Card, apdu: &[u8]) -> Result<(Vec<u8>, u16)> {
    let mut data = Vec::new();
    let mut next = apdu.to_vec();
    loop {
        let r = card.transmit(&next)?;
        if r.len() < 2 {
            return Err(Error::msg("empty answer from the YubiKey"));
        }
        let (d, sw) = r.split_at(r.len() - 2);
        data.extend_from_slice(d);
        if sw[0] == 0x61 {
            next = vec![0x00, 0xa5, 0x00, 0x00]; // SEND REMAINING (OATH)
            continue;
        }
        return Ok((data, u16::from_be_bytes([sw[0], sw[1]])));
    }
}

fn transmit(card: &Card, apdu: &[u8]) -> Result<Vec<u8>> {
    let (data, sw) = raw(card, apdu)?;
    match sw {
        0x9000 => Ok(data),
        0x6985 => Err(Error::msg("the YubiKey was not touched in time (about 15 seconds; it blinks while it waits)")),
        0x6982 => Err(Error::msg("the YubiKey refused: protected, or not set up for this")),
        0x6a82 => Err(Error::msg("this YubiKey lacks the application (OTP or OATH over the smart card interface)")),
        sw => Err(Error::msg(format!("the YubiKey refused the request (status {sw:04x})"))),
    }
}

/// Simple BER-TLV list (tags of one byte, lengths up to 0xffff).
fn tlvs(mut d: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while d.len() >= 2 {
        let tag = d[0];
        let (len, head) = match d[1] {
            0x81 if d.len() >= 3 => (d[2] as usize, 3),
            0x82 if d.len() >= 4 => (u16::from_be_bytes([d[2], d[3]]) as usize, 4),
            l if l < 0x80 => (l as usize, 2),
            _ => break,
        };
        let Some(v) = d.get(head..head + len) else { break };
        out.push((tag, v.to_vec()));
        d = &d[head + len..];
    }
    out
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag, value.len() as u8];
    v.extend_from_slice(value);
    v
}

fn apdu(ins: u8, p1: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![0x00, ins, p1, 0x00, data.len() as u8];
    a.extend_from_slice(data);
    a
}

// ---- OTP application

const SELECT_OTP: &[u8] = &[0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01];

struct OtpStatus {
    version: String,
    used: [bool; 2],
    touch: [bool; 2],
}

fn otp_status(d: &[u8]) -> Result<OtpStatus> {
    if d.len() < 6 {
        return Err(Error::msg("unexpected answer from the YubiKey's OTP application"));
    }
    let t = u16::from_le_bytes([d[4], d[5]]);
    Ok(OtpStatus { version: format!("{}.{}.{}", d[0], d[1], d[2]), used: [t & 0x01 != 0, t & 0x02 != 0], touch: [t & 0x04 != 0, t & 0x08 != 0] })
}

/// The configuration block of a slot (ykdef.h `config_st`) for HMAC-SHA1
/// challenge-response, with its CRC.
fn hmac_config(secret: &[u8; SECRET_LEN], touch: bool) -> [u8; 52] {
    let mut c = [0u8; 52];
    // fixed[16] empty; uid[6] holds the last 4 key bytes, key[16] the first 16
    c[16..20].copy_from_slice(&secret[16..20]);
    c[22..38].copy_from_slice(&secret[..16]);
    c[45] = 0x04 | 0x20; // ext: SERIAL_API_VISIBLE | ALLOW_UPDATE
    c[46] = 0x40; // tkt: CHAL_RESP
    c[47] = 0x22 | if touch { 0x08 } else { 0 }; // cfg: CHAL_HMAC (| CHAL_BTN_TRIG)
    let crc = !crc16(&c[..50]);
    c[50..52].copy_from_slice(&crc.to_le_bytes());
    c
}

/// The YubiKey's CRC-16 (ISO 13239).
fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for b in data {
        crc ^= *b as u16;
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

fn write_slot(card: &Card, slot: u8, config: &[u8; 52]) -> Result<OtpStatus> {
    let mut data = config.to_vec();
    data.extend_from_slice(&[0; 6]); // current access code: none
    otp_status(&transmit(card, &apdu(0x01, if slot == 1 { 0x01 } else { 0x03 }, &data))?)
}

// ---- OATH application

const SELECT_OATH: &[u8] = &[0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];

/// Selects OATH; returns (version, password set).
fn select_oath(card: &Card) -> Result<(String, bool)> {
    let t = tlvs(&transmit(card, SELECT_OATH)?);
    let version = t.iter().find(|(k, _)| *k == 0x79).map(|(_, v)| v.iter().map(u8::to_string).collect::<Vec<_>>().join(".")).unwrap_or_default();
    Ok((version, t.iter().any(|(k, _)| *k == 0x74)))
}

fn oath_names(card: &Card) -> Result<Vec<String>> {
    let t = tlvs(&transmit(card, &[0x00, 0xa1, 0x00, 0x00])?);
    Ok(t.into_iter().filter(|(k, v)| *k == 0x72 && !v.is_empty()).map(|(_, v)| String::from_utf8_lossy(&v[1..]).into_owned()).collect())
}

fn no_password(password: bool) -> Result<()> {
    if password {
        return Err(Error::msg("the YubiKey's OATH application is protected by a password (set in Yubico Authenticator); not supported yet"));
    }
    Ok(())
}

fn oath_calculate_apdu(challenge: &[u8]) -> Vec<u8> {
    let mut data = tlv(0x71, OATH_NAME.as_bytes());
    data.extend(tlv(0x74, challenge));
    apdu(0xa2, 0x00, &data)
}

// ---------------------------------------------------------------------------

impl YubiKey {
    fn card(&self) -> Result<Card> {
        self.host.card_open(READER)
    }
}

impl FactorProvider for YubiKey {
    fn manifest() -> Manifest {
        Manifest::new("yubikey", "YubiKey", env!("CARGO_PKG_VERSION"), Class::Professional)
            .factor(FactorUse::Factor, Binding::Portable, true)
            .need(Need::Smartcard)
            .option("slot", &["advanced"], "OTP slot 1 or 2 instead of the OATH entry (no touch possible there)")
            .describe("A YubiKey as the hardware part of the database password: an OATH entry \"MistARCs\" (HMAC-SHA256, touch required) or an OTP slot, over the smart card interface.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let place = match options.get("slot").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            None => Place::Oath,
            Some("1") => Place::Slot(1),
            Some("2") => Place::Slot(2),
            Some(o) => return Err(Error::msg(format!("slot is 1 or 2, not '{o}'"))),
        };
        Ok(Self { host, place })
    }

    fn status(&self) -> Result<String> {
        let card = self.card()?;
        let otp = otp_status(&transmit(&card, SELECT_OTP)?)?;
        let slot = |i: usize| {
            if !otp.used[i] {
                "empty"
            } else if otp.touch[i] {
                "types on touch (Yubico OTP, HOTP or static password)"
            } else {
                "no touch output (e.g. challenge-response)"
            }
        };
        let oath = match select_oath(&card) {
            Ok((version, true)) => serde_json::json!({ "version": version, "password": true }),
            Ok((version, false)) => {
                let names = oath_names(&card)?;
                serde_json::json!({ "version": version, "password": false, "entries": names.len(), "entry": names.iter().any(|n| n == OATH_NAME) })
            }
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        };
        Ok(serde_json::json!({ "firmware": otp.version, "slot1": slot(0), "slot2": slot(1), "oath": oath, "entry_name": OATH_NAME }).to_string())
    }

    fn check_free(&self) -> Result<()> {
        let card = self.card()?;
        match self.place {
            Place::Oath => {
                let (_, password) = select_oath(&card)?;
                no_password(password)?;
                if oath_names(&card)?.iter().any(|n| n == OATH_NAME) {
                    return Err(Error::msg(format!(
                        "the YubiKey has a \"{OATH_NAME}\" OATH entry already; it is never overwritten (delete it in Yubico Authenticator if it is unused)"
                    )));
                }
            }
            Place::Slot(s) => {
                if otp_status(&transmit(&card, SELECT_OTP)?)?.used[s as usize - 1] {
                    return Err(Error::msg(format!("OTP slot {s} of the YubiKey is in use; it is never overwritten")));
                }
            }
        }
        Ok(())
    }

    fn enroll(&self, secret: &[u8]) -> Result<()> {
        let secret: &[u8; SECRET_LEN] = secret.try_into().map_err(|_| Error::msg("the secret must have 20 bytes"))?;
        self.check_free()?;
        let card = self.card()?;
        match self.place {
            Place::Oath => {
                select_oath(&card)?;
                let mut key = vec![0x22, 6]; // TOTP | HMAC-SHA256, 6 digits
                key.extend_from_slice(secret);
                let mut data = tlv(0x71, OATH_NAME.as_bytes());
                data.extend(tlv(0x73, &key));
                data.extend([0x78, 0x02]); // property: require touch (tag + value, no length)
                transmit(&card, &apdu(0x01, 0x00, &data)).map(|_| ())
            }
            Place::Slot(s) => {
                transmit(&card, SELECT_OTP)?;
                let after = write_slot(&card, s, &hmac_config(secret, false))?;
                if !after.used[s as usize - 1] {
                    return Err(Error::msg("the YubiKey did not accept the configuration"));
                }
                Ok(())
            }
        }
    }

    fn remove(&self) -> Result<()> {
        let card = self.card()?;
        match self.place {
            Place::Oath => {
                select_oath(&card)?;
                transmit(&card, &apdu(0x02, 0x00, &tlv(0x71, OATH_NAME.as_bytes()))).map(|_| ())
            }
            Place::Slot(s) => {
                transmit(&card, SELECT_OTP)?;
                write_slot(&card, s, &[0u8; 52]).map(|_| ())
            }
        }
    }

    fn respond(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        let ch = part(self.place, challenge)?;
        let card = self.card()?;
        match self.place {
            Place::Oath => {
                let (_, password) = select_oath(&card)?;
                no_password(password)?;
                let (r, sw) = raw(&card, &oath_calculate_apdu(ch))?;
                match sw {
                    0x9000 => {}
                    0x6984 => return Err(Error::msg(format!("the YubiKey has no \"{OATH_NAME}\" OATH entry (mistarcs db yubikey setup)"))),
                    0x6982 | 0x6985 => return Err(Error::msg("the YubiKey was not touched in time (about 15 seconds; it blinks while it waits)")),
                    sw => return Err(Error::msg(format!("the YubiKey refused the calculation (status {sw:04x})"))),
                }
                let full = tlvs(&r).into_iter().find(|(k, _)| *k == 0x75).map(|(_, v)| v).ok_or_else(|| Error::msg("unexpected OATH answer"))?;
                if full.len() != 33 {
                    return Err(Error::msg("the OATH entry is not HMAC-SHA256 (was it created by MistARCs?)"));
                }
                Ok(full[1..].to_vec())
            }
            Place::Slot(s) => {
                let st = otp_status(&transmit(&card, SELECT_OTP)?)?;
                if !st.used[s as usize - 1] {
                    return Err(Error::msg(format!("OTP slot {s} of the YubiKey is not programmed (mistarcs db yubikey setup --slot {s})")));
                }
                let r = transmit(&card, &apdu(0x01, if s == 1 { 0x30 } else { 0x38 }, ch))?;
                r.get(..20).map(|r| r.to_vec()).ok_or_else(|| Error::msg(format!("short answer: is slot {s} set up for HMAC-SHA1 challenge-response?")))
            }
        }
    }

    fn respond_soft(&self, secret: &[u8], challenge: &[u8]) -> Result<Vec<u8>> {
        if secret.len() != SECRET_LEN {
            return Err(Error::msg("the backup secret has 20 bytes"));
        }
        let ch = part(self.place, challenge)?;
        Ok(match self.place {
            Place::Oath => hmac_sha256(secret, ch),
            Place::Slot(_) => hmac_sha1(secret, ch),
        })
    }

    fn probe(&self, challenge: &[u8]) -> Result<String> {
        let ch = part(self.place, challenge)?;
        let card = self.card()?;
        let request = match self.place {
            Place::Oath => {
                select_oath(&card)?;
                oath_calculate_apdu(ch)
            }
            Place::Slot(s) => {
                transmit(&card, SELECT_OTP)?;
                apdu(0x01, if s == 1 { 0x30 } else { 0x38 }, ch)
            }
        };
        let t = self.host.now_ms();
        let (data, sw) = raw(&card, &request)?;
        Ok(format!("{:?}: {} data bytes, status {sw:04x}, after {} ms", self.place, data.len(), self.host.now_ms().saturating_sub(t)))
    }
}

export_factor_plugin!(YubiKey);

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc_hmac_vectors() {
        // RFC 2202 test case 2 and RFC 4231 test case 2
        assert_eq!(hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        assert_eq!(hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn challenge_parts() {
        let ch = [7u8; 64];
        assert_eq!(part(Place::Oath, &ch).unwrap().len(), 32);
        assert_eq!(part(Place::Slot(2), &ch).unwrap().len(), 64);
        assert!(part(Place::Slot(2), &ch[..40]).is_err());
    }

    #[test]
    fn slot_config_layout_and_crc() {
        let secret: [u8; 20] = std::array::from_fn(|i| i as u8 + 1);
        let c = hmac_config(&secret, false);
        assert_eq!(&c[22..38], &secret[..16]);
        assert_eq!(&c[16..20], &secret[16..]);
        assert_eq!((c[46], c[47]), (0x40, 0x22));
        assert_eq!(crc16(&c), 0xf0b8); // the CRC residue of a valid block
    }

    #[test]
    fn tlv_roundtrip() {
        let t = tlvs(&[0x71, 2, b'a', b'b', 0x75, 0x81, 3, 1, 2, 3]);
        assert_eq!(t, vec![(0x71, b"ab".to_vec()), (0x75, vec![1, 2, 3])]);
        assert_eq!(tlv(0x74, &[9, 9]), vec![0x74, 2, 9, 9]);
    }

    #[test]
    fn manifest_is_a_factor() {
        let m = YubiKey::manifest();
        assert_eq!((m.kind.as_str(), m.role), ("yubikey", Role::Factor));
        assert_eq!(m.factor, Some(FactorTraits { usage: FactorUse::Factor, binding: Binding::Portable, privacy: true }));
        assert!(m.needs.contains(&Need::Smartcard));
    }
}

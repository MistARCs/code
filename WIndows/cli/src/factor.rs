//! The database's second factor: codeword or YubiKey (OATH or OTP slot).

use crate::*;

/// Where on the YubiKey the database factor lives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Hw {
    /// the OATH entry "MistARCs" (HMAC-SHA256, touch required)
    Oath,
    /// an OTP slot (HMAC-SHA1, no touch over the smart card interface)
    Slot(u8),
}

/// Second part of the database password.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Factor {
    Codeword,
    YubiKey(Hw),
}

impl Factor {
    pub(crate) fn describe(self) -> String {
        match self {
            Factor::Codeword => "codeword".into(),
            Factor::YubiKey(Hw::Oath) => "YubiKey (OATH entry, touch)".into(),
            Factor::YubiKey(Hw::Slot(s)) => format!("YubiKey (OTP slot {s})"),
        }
    }
}

/// The second factor as given: what opens the database together with the
/// master password.
pub(crate) enum Answer {
    Codeword(Zeroizing<String>),
    Hardware(Zeroizing<Vec<u8>>),
}

impl Answer {
    pub(crate) fn locator(&self, password: &[u8]) -> Result<DbLocator> {
        match self {
            Answer::Codeword(c) => DbLocator::derive(password, c),
            Answer::Hardware(r) => DbLocator::derive_with(password, SecondFactor::Hardware(r)),
        }
    }

    /// What the TPM seals: version, kind, value.
    pub(crate) fn sealed(&self) -> Zeroizing<Vec<u8>> {
        let (kind, value): (u8, &[u8]) = match self {
            Answer::Codeword(c) => (1, c.trim().as_bytes()),
            Answer::Hardware(r) => (2, r),
        };
        let mut v = Zeroizing::new(vec![1u8, kind]);
        v.extend_from_slice(value);
        v
    }

    /// The sealed answer, if it is one for `factor`.
    pub(crate) fn unsealed(data: &[u8], factor: Factor) -> Result<Self> {
        match (data, factor) {
            ([1, 1, rest @ ..], Factor::Codeword) if !rest.is_empty() => {
                Ok(Answer::Codeword(Zeroizing::new(String::from_utf8(rest.to_vec()).context("sealed codeword is not text")?)))
            }
            ([1, 2, rest @ ..], Factor::YubiKey(_)) if !rest.is_empty() => Ok(Answer::Hardware(Zeroizing::new(rest.to_vec()))),
            ([1, ..], _) => bail!("the TPM holds a different kind of second factor (switched since? mistarcs db unlock off, then tpm)"),
            _ => bail!("unknown sealed data"),
        }
    }
}

pub(crate) fn hw_from(slot: Option<u8>) -> Result<Hw> {
    Ok(match slot {
        Some(s) => Hw::Slot(check_slot(s)?),
        None => Hw::Oath,
    })
}

pub(crate) fn check_slot(slot: u8) -> Result<u8> {
    ensure!(slot == 1 || slot == 2, "a YubiKey has the OTP slots 1 and 2");
    Ok(slot)
}

/// The YubiKey provider plugin, for one place on the key.
pub(crate) fn yubikey_provider(connectors: &mistarcs_plugin_host::Connectors, hw: Hw) -> Result<mistarcs_plugin_host::Factor> {
    let mut opts = mistarcs_backends::Options::new();
    if let Hw::Slot(s) = hw {
        opts.insert("slot".into(), s.to_string());
    }
    connectors.factor("yubikey", &opts)
}

/// Input of `respond_soft`: secret length, secret, challenge.
pub(crate) fn soft_input(secret: &[u8], challenge: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(1 + secret.len() + challenge.len()));
    v.push(secret.len() as u8);
    v.extend_from_slice(secret);
    v.extend_from_slice(challenge);
    v
}

/// One random challenge: does the key answer like the secret?
pub(crate) fn yubikey_check(provider: &mistarcs_plugin_host::Factor, hw: Hw, secret: &[u8]) -> Result<bool> {
    let mut test = [0u8; 64];
    getrandom::fill(&mut test).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
    if hw == Hw::Oath {
        eprintln!("Touch your YubiKey when it blinks...");
    }
    let device = provider.call("respond", &test)?;
    let soft = provider.call("respond_soft", &soft_input(secret, &test))?;
    Ok(device == soft)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_answers() {
        let a = Answer::Codeword(Zeroizing::new(" alpha ".to_string()));
        let data = a.sealed();
        assert_eq!(&data[..2], &[1, 1]);
        assert!(matches!(Answer::unsealed(&data, Factor::Codeword), Ok(Answer::Codeword(c)) if c.as_str() == "alpha"));
        assert!(Answer::unsealed(&data, Factor::YubiKey(Hw::Oath)).is_err());
        let h = Answer::Hardware(Zeroizing::new(vec![7; 32])).sealed();
        assert!(matches!(Answer::unsealed(&h, Factor::YubiKey(Hw::Oath)), Ok(Answer::Hardware(r)) if r.len() == 32));
        assert!(Answer::unsealed(&[9, 9], Factor::Codeword).is_err());
    }
}

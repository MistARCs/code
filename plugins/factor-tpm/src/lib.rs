//! Unlock aid: the TPM of a fixed PC keeps the database's second factor (the
//! codeword, or the YubiKey's answer for this password) sealed, so MistARCs
//! does not ask for it on that PC. The master password is still needed, and
//! on any other PC the second factor is asked for as before.
//!
//! Windows: an RSA-2048 key in the TPM through the Microsoft Platform Crypto
//! Provider (no admin rights; the private key never leaves the chip), named
//! by the option `key_name`. The second factor is encrypted with it (OAEP,
//! SHA-256) into `unlock.sealed` in the granted folder (option `path`); only
//! this TPM can decrypt it. Linux: TPM 2.0 commands on `/dev/tpmrm0` (option
//! `device`; `tcp:host:port` for a simulator such as swtpm): a sealed data
//! object under an ECC storage key that the TPM derives from its owner seed
//! on every call; the file holds the object's encrypted parts, which only
//! this TPM can load. A native plugin: it calls the operating system.
//!
//! Operations (security provider): `enroll` seals, `respond` unseals,
//! `remove` deletes key and file, `status`, `check_free`.

use mistarcs_plugin_sdk::*;

const SEALED: &str = "unlock.sealed";
/// RSA-2048 with OAEP/SHA-256 encrypts at most 190 bytes.
const MAX_SECRET: usize = 190;

struct Tpm {
    host: Host,
    key_name: String,
    /// Linux: the TPM device (or `tcp:host:port` for a simulator)
    device: String,
}

#[cfg(windows)]
mod ncrypt {
    use mistarcs_plugin_sdk::{Error, Result};
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_KEY_HANDLE,
        NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDecrypt,
        NCryptDeleteKey, NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
    };

    /// NTE_BAD_KEYSET: no key of that name.
    const NTE_BAD_KEYSET: i32 = 0x8009_0016_u32 as i32;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn check(what: &str, hr: i32) -> Result<()> {
        if hr == 0 { Ok(()) } else { Err(Error::msg(format!("TPM: {what} failed (0x{:08x})", hr as u32))) }
    }

    struct Provider(NCRYPT_PROV_HANDLE);

    impl Drop for Provider {
        fn drop(&mut self) {
            unsafe { NCryptFreeObject(self.0) };
        }
    }

    pub struct Key(NCRYPT_KEY_HANDLE);

    impl Drop for Key {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe { NCryptFreeObject(self.0) };
            }
        }
    }

    fn provider() -> Result<Provider> {
        let mut h: NCRYPT_PROV_HANDLE = 0;
        check("opening the Microsoft Platform Crypto Provider (no TPM?)", unsafe { NCryptOpenStorageProvider(&mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0) })?;
        Ok(Provider(h))
    }

    pub fn available() -> Result<()> {
        provider().map(|_| ())
    }

    /// The key, or `None` if it does not exist.
    pub fn open(name: &str) -> Result<Option<Key>> {
        let p = provider()?;
        let mut k: NCRYPT_KEY_HANDLE = 0;
        let n = wide(name);
        match unsafe { NCryptOpenKey(p.0, &mut k, n.as_ptr(), 0, NCRYPT_SILENT_FLAG) } {
            0 => Ok(Some(Key(k))),
            NTE_BAD_KEYSET => Ok(None),
            hr => Err(Error::msg(format!("TPM: opening the key failed (0x{:08x})", hr as u32))),
        }
    }

    pub fn create(name: &str) -> Result<Key> {
        let p = provider()?;
        let mut k: NCRYPT_KEY_HANDLE = 0;
        let n = wide(name);
        check("creating a key", unsafe { NCryptCreatePersistedKey(p.0, &mut k, BCRYPT_RSA_ALGORITHM, n.as_ptr(), 0, 0) })?;
        let key = Key(k);
        let bits: u32 = 2048;
        check("setting the key length", unsafe { NCryptSetProperty(key.0, NCRYPT_LENGTH_PROPERTY, (&bits as *const u32).cast(), 4, 0) })?;
        check("finishing the key", unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) })?;
        Ok(key)
    }

    fn padding() -> BCRYPT_OAEP_PADDING_INFO {
        BCRYPT_OAEP_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, pbLabel: std::ptr::null_mut(), cbLabel: 0 }
    }

    fn run(
        what: &str,
        f: unsafe extern "system" fn(NCRYPT_KEY_HANDLE, *const u8, u32, *const core::ffi::c_void, *mut u8, u32, *mut u32, u32) -> i32,
        key: &Key,
        input: &[u8],
    ) -> Result<Vec<u8>> {
        let pad = padding();
        let pad_ptr = (&pad as *const BCRYPT_OAEP_PADDING_INFO).cast();
        let flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
        let mut len = 0u32;
        check(what, unsafe { f(key.0, input.as_ptr(), input.len() as u32, pad_ptr, std::ptr::null_mut(), 0, &mut len, flags) })?;
        let mut out = vec![0u8; len as usize];
        check(what, unsafe { f(key.0, input.as_ptr(), input.len() as u32, pad_ptr, out.as_mut_ptr(), len, &mut len, flags) })?;
        out.truncate(len as usize);
        Ok(out)
    }

    pub fn encrypt(key: &Key, data: &[u8]) -> Result<Vec<u8>> {
        run("sealing", NCryptEncrypt, key, data)
    }

    pub fn decrypt(key: &Key, data: &[u8]) -> Result<Vec<u8>> {
        run("unsealing (another PC, or the TPM was reset?)", NCryptDecrypt, key, data)
    }

    /// Deletes the key (also frees the handle).
    pub fn delete(mut key: Key) -> Result<()> {
        let h = std::mem::replace(&mut key.0, 0);
        check("deleting the key", unsafe { NCryptDeleteKey(h, 0) })
    }
}

/// TPM 2.0 commands on the device file (Linux `/dev/tpmrm0`, the kernel's
/// resource manager) or, for tests with a simulator, a TCP connection
/// (`tcp:host:port`, e.g. swtpm in socket mode: the same command bytes).
#[cfg(not(windows))]
mod tpm2 {
    use std::io::{Read, Write};

    use mistarcs_plugin_sdk::{Error, Result};

    const ST_NO_SESSIONS: u16 = 0x8001;
    const ST_SESSIONS: u16 = 0x8002;
    const CC_CREATE_PRIMARY: u32 = 0x0131;
    const CC_CREATE: u32 = 0x0153;
    const CC_LOAD: u32 = 0x0157;
    const CC_UNSEAL: u32 = 0x015e;
    const CC_FLUSH_CONTEXT: u32 = 0x0165;
    const RH_OWNER: u32 = 0x4000_0001;
    const RS_PW: u32 = 0x4000_0009;

    enum Conn {
        File(std::fs::File),
        Tcp(std::net::TcpStream),
    }

    pub struct Device {
        conn: Conn,
    }

    fn tpm2b(v: &[u8]) -> Vec<u8> {
        let mut out = (v.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(v);
        out
    }

    /// Reads a TPM2B at `at`: (contents with the size prefix, end).
    fn take_tpm2b(r: &[u8], at: usize) -> Result<(Vec<u8>, usize)> {
        let short = || Error::msg("TPM: short answer");
        let n = u16::from_be_bytes(r.get(at..at + 2).ok_or_else(short)?.try_into().expect("2 bytes")) as usize;
        let end = at + 2 + n;
        Ok((r.get(at..end).ok_or_else(short)?.to_vec(), end))
    }

    fn u32_at(r: &[u8], at: usize) -> Result<u32> {
        Ok(u32::from_be_bytes(r.get(at..at + 4).ok_or_else(|| Error::msg("TPM: short answer"))?.try_into().expect("4 bytes")))
    }

    impl Device {
        pub fn open(path: &str) -> Result<Self> {
            if let Some(addr) = path.strip_prefix("tcp:") {
                let s = std::net::TcpStream::connect(addr).map_err(|e| Error::msg(format!("TPM simulator {addr}: {e}")))?;
                return Ok(Self { conn: Conn::Tcp(s) });
            }
            let f = std::fs::OpenOptions::new().read(true).write(true).open(path).map_err(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => Error::msg(format!(
                    "no access to {path}: add your user to the group 'tss' (sudo usermod -aG tss $USER, then log in again)"
                )),
                std::io::ErrorKind::NotFound => Error::msg(format!("no TPM found ({path} does not exist)")),
                _ => Error::msg(format!("cannot open {path}: {e}")),
            })?;
            Ok(Self { conn: Conn::File(f) })
        }

        fn exchange(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
            let io = |e: std::io::Error| Error::msg(format!("TPM: {e}"));
            match &mut self.conn {
                Conn::File(f) => {
                    f.write_all(cmd).map_err(io)?;
                    let mut buf = vec![0u8; 4096];
                    let n = f.read(&mut buf).map_err(io)?;
                    buf.truncate(n);
                    Ok(buf)
                }
                Conn::Tcp(s) => {
                    s.write_all(cmd).map_err(io)?;
                    let mut head = [0u8; 10];
                    s.read_exact(&mut head).map_err(io)?;
                    let size = u32::from_be_bytes(head[2..6].try_into().expect("4 bytes")) as usize;
                    let mut rest = vec![0u8; size.saturating_sub(10)];
                    s.read_exact(&mut rest).map_err(io)?;
                    let mut r = head.to_vec();
                    r.extend(rest);
                    Ok(r)
                }
            }
        }

        /// One command; `auth`: one password session with an empty password.
        fn command(&mut self, what: &str, cc: u32, handles: &[u32], auth: bool, params: &[u8]) -> Result<Vec<u8>> {
            let mut body = Vec::new();
            for h in handles {
                body.extend_from_slice(&h.to_be_bytes());
            }
            if auth {
                body.extend_from_slice(&9u32.to_be_bytes()); // size of the authorization area
                body.extend_from_slice(&RS_PW.to_be_bytes());
                body.extend_from_slice(&[0, 0]); // nonce
                body.push(0); // session attributes
                body.extend_from_slice(&[0, 0]); // empty password
            }
            body.extend_from_slice(params);
            let mut cmd = (if auth { ST_SESSIONS } else { ST_NO_SESSIONS }).to_be_bytes().to_vec();
            cmd.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
            cmd.extend_from_slice(&cc.to_be_bytes());
            cmd.extend(body);
            let r = self.exchange(&cmd)?;
            let rc = u32_at(&r, 6)?;
            if rc != 0 {
                let hint = if cc == CC_CREATE_PRIMARY && (rc & 0xff) == 0x8e { " (the TPM's owner hierarchy has a password)" } else { "" };
                return Err(Error::msg(format!("TPM: {what} failed (0x{rc:x}){hint}")));
            }
            Ok(r)
        }

        /// The storage key: ECC P-256 with AES-128-CFB, derived from the owner
        /// seed, the same on every call, so nothing has to be kept.
        pub fn primary(&mut self) -> Result<u32> {
            let mut public = Vec::new();
            public.extend_from_slice(&0x0023u16.to_be_bytes()); // ECC
            public.extend_from_slice(&0x000bu16.to_be_bytes()); // SHA-256
            // fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt
            public.extend_from_slice(&0x0003_0472u32.to_be_bytes());
            public.extend_from_slice(&[0, 0]); // auth policy
            public.extend_from_slice(&0x0006u16.to_be_bytes()); // AES
            public.extend_from_slice(&128u16.to_be_bytes());
            public.extend_from_slice(&0x0043u16.to_be_bytes()); // CFB
            public.extend_from_slice(&0x0010u16.to_be_bytes()); // scheme: NULL
            public.extend_from_slice(&0x0003u16.to_be_bytes()); // NIST P-256
            public.extend_from_slice(&0x0010u16.to_be_bytes()); // kdf: NULL
            public.extend_from_slice(&[0, 0, 0, 0]); // unique: empty x, y
            let mut params = tpm2b(&[0, 0, 0, 0]); // sensitive: empty auth, empty data
            params.extend(tpm2b(&public));
            params.extend_from_slice(&[0, 0]); // outside info
            params.extend_from_slice(&0u32.to_be_bytes()); // no PCRs
            let r = self.command("creating the storage key", CC_CREATE_PRIMARY, &[RH_OWNER], true, &params)?;
            u32_at(&r, 10)
        }

        /// A sealed data object under `parent`: (private, public), both TPM2B.
        pub fn seal(&mut self, parent: u32, data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
            let mut sensitive = vec![0, 0]; // empty auth
            sensitive.extend(tpm2b(data));
            let mut public = Vec::new();
            public.extend_from_slice(&0x0008u16.to_be_bytes()); // KEYEDHASH
            public.extend_from_slice(&0x000bu16.to_be_bytes()); // SHA-256
            public.extend_from_slice(&0x0000_0452u32.to_be_bytes()); // fixedTPM | fixedParent | userWithAuth | noDA
            public.extend_from_slice(&[0, 0]); // auth policy
            public.extend_from_slice(&0x0010u16.to_be_bytes()); // scheme: NULL
            public.extend_from_slice(&[0, 0]); // unique
            let mut params = tpm2b(&sensitive);
            params.extend(tpm2b(&public));
            params.extend_from_slice(&[0, 0]);
            params.extend_from_slice(&0u32.to_be_bytes());
            let r = self.command("sealing", CC_CREATE, &[parent], true, &params)?;
            let (private, end) = take_tpm2b(&r, 14)?; // header, parameter size
            let (public, _) = take_tpm2b(&r, end)?;
            Ok((private, public))
        }

        pub fn unseal(&mut self, parent: u32, private: &[u8], public: &[u8]) -> Result<Vec<u8>> {
            let mut params = private.to_vec();
            params.extend_from_slice(public);
            let r = self.command("loading the sealed object (another PC, or the TPM was cleared?)", CC_LOAD, &[parent], true, &params)?;
            let object = u32_at(&r, 10)?;
            let r = self.command("unsealing", CC_UNSEAL, &[object], true, &[]);
            self.flush(object);
            let (data, _) = take_tpm2b(&r?, 14)?;
            Ok(data[2..].to_vec())
        }

        pub fn flush(&mut self, handle: u32) {
            let _ = self.command("flushing", CC_FLUSH_CONTEXT, &[], false, &handle.to_be_bytes());
        }
    }

    /// File format: "MTP2", private, public.
    pub fn pack(private: &[u8], public: &[u8]) -> Vec<u8> {
        let mut v = b"MTP2".to_vec();
        v.extend_from_slice(private);
        v.extend_from_slice(public);
        v
    }

    pub fn unpack(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if !blob.starts_with(b"MTP2") {
            return Err(Error::msg("the sealed file is not from a Linux TPM"));
        }
        let (private, end) = take_tpm2b(blob, 4)?;
        let (public, _) = take_tpm2b(blob, end)?;
        Ok((private, public))
    }
}

/// The platform part: seal / unseal with this PC's TPM.
#[cfg(windows)]
mod platform {
    use super::ncrypt;
    use mistarcs_plugin_sdk::{Error, Result};

    pub fn available(_device: &str) -> Result<()> {
        ncrypt::available()
    }
    pub fn key_exists(key_name: &str) -> Result<bool> {
        ncrypt::open(key_name).map(|k| k.is_some())
    }
    pub fn seal(key_name: &str, _device: &str, secret: &[u8]) -> Result<Vec<u8>> {
        let key = ncrypt::create(key_name)?;
        let sealed = ncrypt::encrypt(&key, secret).and_then(|blob| {
            // check right away that this TPM can open it again
            if ncrypt::decrypt(&key, &blob)? != secret {
                return Err(Error::msg("TPM: the sealed data does not come back unchanged"));
            }
            Ok(blob)
        });
        if sealed.is_err() {
            let _ = ncrypt::delete(key);
        }
        sealed
    }
    pub fn unseal(key_name: &str, _device: &str, blob: &[u8]) -> Result<Vec<u8>> {
        let key = ncrypt::open(key_name)?.ok_or_else(|| Error::msg("the TPM key is gone (TPM reset?); set it up again: mistarcs db unlock tpm"))?;
        ncrypt::decrypt(&key, blob)
    }
    pub fn forget(key_name: &str) -> Result<()> {
        if let Some(key) = ncrypt::open(key_name)? {
            ncrypt::delete(key)?;
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::tpm2;
    use mistarcs_plugin_sdk::{Error, Result};

    pub fn available(device: &str) -> Result<()> {
        tpm2::Device::open(device).map(|_| ())
    }
    /// Nothing is kept in the TPM: the storage key is derived on every call.
    pub fn key_exists(_key_name: &str) -> Result<bool> {
        Ok(false)
    }
    pub fn seal(_key_name: &str, device: &str, secret: &[u8]) -> Result<Vec<u8>> {
        let mut t = tpm2::Device::open(device)?;
        let parent = t.primary()?;
        let r = t.seal(parent, secret).and_then(|(private, public)| {
            // check right away that this TPM can open it again
            if t.unseal(parent, &private, &public)? != secret {
                return Err(Error::msg("TPM: the sealed data does not come back unchanged"));
            }
            Ok(tpm2::pack(&private, &public))
        });
        t.flush(parent);
        r
    }
    pub fn unseal(_key_name: &str, device: &str, blob: &[u8]) -> Result<Vec<u8>> {
        let (private, public) = tpm2::unpack(blob)?;
        let mut t = tpm2::Device::open(device)?;
        let parent = t.primary()?;
        let r = t.unseal(parent, &private, &public);
        t.flush(parent);
        r
    }
    pub fn forget(_key_name: &str) -> Result<()> {
        Ok(())
    }
}

impl Tpm {
    fn sealed_exists(&self) -> bool {
        self.host.fs_exists(SEALED).unwrap_or(false)
    }
}

impl FactorProvider for Tpm {
    fn manifest() -> Manifest {
        Manifest::new("tpm", "TPM unlock aid", env!("CARGO_PKG_VERSION"), Class::Professional)
            .factor(FactorUse::UnlockAid, Binding::ThisComputer, false)
            .need(Need::Fs)
            .option("path", &["required"], "folder for the sealed file")
            .option("key_name", &["required"], "name of the TPM key (Windows)")
            .option("device", &["advanced"], "Linux: TPM device, or tcp:host:port for a simulator")
            .default_value("/dev/tpmrm0")
            .describe("Keeps the database's second factor sealed by this PC's TPM, so it is not asked for here (Windows: Microsoft Platform Crypto Provider; Linux: TPM 2.0 on /dev/tpmrm0). The master password stays required.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let key_name = options.get("key_name").cloned().unwrap_or_default();
        if key_name.is_empty() || key_name.len() > 100 || !key_name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
            return Err(Error::msg("invalid key_name"));
        }
        let device = options.get("device").map(|d| d.trim().to_string()).filter(|d| !d.is_empty()).unwrap_or_else(|| "/dev/tpmrm0".into());
        Ok(Self { host, key_name, device })
    }

    fn status(&self) -> Result<String> {
        let available = platform::available(&self.device);
        let key = available.is_ok() && platform::key_exists(&self.key_name).unwrap_or(false);
        Ok(serde_json::json!({
            "tpm": available.as_ref().map(|_| "available".to_string()).unwrap_or_else(|e| e.to_string()),
            "key": key,
            "sealed": self.sealed_exists(),
        })
        .to_string())
    }

    fn check_free(&self) -> Result<()> {
        platform::available(&self.device)?;
        if platform::key_exists(&self.key_name)? || self.sealed_exists() {
            return Err(Error::msg("the TPM unlock aid is set up already for this home (mistarcs db unlock off first)"));
        }
        Ok(())
    }

    fn enroll(&self, secret: &[u8]) -> Result<()> {
        if secret.is_empty() || secret.len() > MAX_SECRET {
            return Err(Error::msg(format!("the TPM can seal 1 to {MAX_SECRET} bytes")));
        }
        self.check_free()?;
        let blob = platform::seal(&self.key_name, &self.device, secret)?;
        if let Err(e) = self.host.fs_write(SEALED, &blob) {
            let _ = platform::forget(&self.key_name);
            return Err(e);
        }
        Ok(())
    }

    fn remove(&self) -> Result<()> {
        platform::forget(&self.key_name)?;
        match self.host.fs_delete(SEALED) {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn respond(&self, _challenge: &[u8]) -> Result<Vec<u8>> {
        let blob = self.host.fs_read(SEALED).map_err(|_| Error::msg("no sealed second factor on this PC (mistarcs db unlock tpm)"))?;
        platform::unseal(&self.key_name, &self.device, &blob)
    }

    fn respond_soft(&self, _secret: &[u8], _challenge: &[u8]) -> Result<Vec<u8>> {
        Err(Error::msg("the TPM unlock aid has no backup secret: on another PC the second factor is asked for"))
    }
}

export_factor_plugin!(Tpm);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_is_a_factor_with_fs() {
        let m = Tpm::manifest();
        assert_eq!((m.kind.as_str(), m.role), ("tpm", Role::Factor));
        assert_eq!(m.factor, Some(FactorTraits { usage: FactorUse::UnlockAid, binding: Binding::ThisComputer, privacy: false }));
        assert!(m.needs.contains(&Need::Fs));
        assert!(m.options.iter().any(|o| o.name == "key_name" && o.required));
    }
}

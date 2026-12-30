//! Smart card sessions for plugins (host API 1.4): APDUs through the
//! operating system's smart card service (PC/SC: winscard on Windows, the
//! PCSC framework on macOS, pcscd on Linux), no admin rights needed. On Linux
//! the program speaks pcscd's socket protocol itself, so the static build
//! (Tails) needs no pcsc-lite library.
//!
//! A session holds its card in a transaction from `open` to drop, so no other
//! program can talk to the card in between (e.g. interrupt a wait for a
//! touch). Each session lives on its own small thread that owns the card and
//! the transaction and takes the APDUs through a channel.

/// One APDU for the session thread, with the channel for its answer.
#[cfg(any(windows, target_os = "macos"))]
type Request = (Vec<u8>, std::sync::mpsc::Sender<Result<Vec<u8>, String>>);

/// An open card, held exclusively until dropped.
pub(crate) struct Session {
    #[cfg(any(windows, target_os = "macos"))]
    tx: std::sync::mpsc::Sender<Request>,
    #[cfg(target_os = "linux")]
    card: std::sync::Mutex<pcscd::Card>,
}

#[cfg(any(windows, target_os = "macos"))]
mod imp {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{Request, Session};

    const BUSY: &str = "another program is using the smart card (e.g. Yubico Authenticator); close it and try again";
    /// How long to wait for another program to release the card.
    const TRIES: u32 = 40;
    const PAUSE: Duration = Duration::from_millis(250);

    fn busy(e: pcsc::Error) -> String {
        match e {
            pcsc::Error::SharingViolation => BUSY.into(),
            e => format!("cannot open the smart card: {e}"),
        }
    }

    fn waiting(tries: u32) {
        if tries == 3 {
            eprintln!("(waiting for another program to release the smart card, e.g. Yubico Authenticator...)");
        }
    }

    impl Session {
        /// Opens the first card whose reader name contains `filter`.
        pub fn open(filter: &str) -> Result<Self, String> {
            let filter = filter.to_string();
            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
            let (tx, rx) = mpsc::channel::<Request>();
            std::thread::Builder::new()
                .name("smartcard".into())
                .spawn(move || {
                    let ctx = match pcsc::Context::establish(pcsc::Scope::User) {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("the smart card service is not available: {e}")));
                            return;
                        }
                    };
                    let readers: Vec<std::ffi::CString> = match ctx.list_readers_len().map(|n| vec![0u8; n]) {
                        Ok(mut buf) => match ctx.list_readers(&mut buf) {
                            Ok(r) => r.map(|r| r.to_owned()).collect(),
                            Err(_) => Vec::new(),
                        },
                        Err(_) => Vec::new(),
                    };
                    let Some(reader) = readers.iter().find(|r| r.to_string_lossy().contains(filter.as_str())) else {
                        let _ = ready_tx.send(Err(format!("no smart card reader matching '{filter}' (plugged in?)")));
                        return;
                    };
                    let mut tries = 0;
                    let mut card = loop {
                        match ctx.connect(reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY) {
                            Ok(c) => break c,
                            Err(pcsc::Error::SharingViolation) if tries < TRIES => {
                                waiting(tries);
                                tries += 1;
                                std::thread::sleep(PAUSE);
                            }
                            Err(e) => {
                                let _ = ready_tx.send(Err(busy(e)));
                                return;
                            }
                        }
                    };
                    let mut tries = 0;
                    let transaction = loop {
                        match card.transaction2() {
                            Ok(t) => break t,
                            Err((_, pcsc::Error::SharingViolation)) if tries < TRIES => {
                                waiting(tries);
                                tries += 1;
                                std::thread::sleep(PAUSE);
                            }
                            Err((_, e)) => {
                                let _ = ready_tx.send(Err(busy(e)));
                                return;
                            }
                        }
                    };
                    let _ = ready_tx.send(Ok(()));
                    let mut buf = vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];
                    while let Ok((apdu, reply)) = rx.recv() {
                        let r = transaction.transmit(&apdu, &mut buf).map(|a| a.to_vec()).map_err(|e| format!("smart card communication failed: {e}"));
                        let _ = reply.send(r);
                    }
                    // the transaction ends and the card is released here
                })
                .map_err(|e| format!("cannot start the smart card thread: {e}"))?;
            ready_rx.recv().map_err(|_| "the smart card thread ended".to_string())??;
            Ok(Self { tx })
        }

        /// Sends one APDU; returns the raw answer (data + status word).
        pub fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, String> {
            let (reply_tx, reply_rx) = mpsc::channel();
            self.tx.send((apdu.to_vec(), reply_tx)).map_err(|_| "the smart card session ended".to_string())?;
            reply_rx.recv().map_err(|_| "the smart card session ended".to_string())?
        }
    }
}

#[cfg(target_os = "linux")]
impl Session {
    /// Opens the first card whose reader name contains `filter`.
    pub fn open(filter: &str) -> Result<Self, String> {
        Ok(Self { card: std::sync::Mutex::new(pcscd::Card::open(filter)?) })
    }

    /// Sends one APDU; returns the raw answer (data + status word).
    pub fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        self.card.lock().unwrap_or_else(|e| e.into_inner()).transmit(apdu)
    }
}

/// pcscd's socket protocol (pcsc-lite), the parts a session needs: version,
/// context, reader list, connect, transaction, transmit. Every request is an
/// 8-byte header (body size, command) and a body of 32-bit fields in host
/// byte order; the answer is the body alone (transmit appends its data).
#[cfg(target_os = "linux")]
mod pcscd {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const SOCKET: &str = "/run/pcscd/pcscd.comm";
    const SOCKET_ENV: &str = "PCSCLITE_CSOCK_NAME";

    const ESTABLISH_CONTEXT: u32 = 0x01;
    const RELEASE_CONTEXT: u32 = 0x02;
    const CONNECT: u32 = 0x04;
    const DISCONNECT: u32 = 0x06;
    const BEGIN_TRANSACTION: u32 = 0x07;
    const END_TRANSACTION: u32 = 0x08;
    const TRANSMIT: u32 = 0x09;
    const VERSION: u32 = 0x11;
    const GET_READERS_STATE: u32 = 0x12;
    const GET_READERS_STATE_SIZE: u32 = 0x16;
    const GET_READERS_STATE_ARRAY: u32 = 0x17;

    /// The protocol this client speaks; servers from 4.4 on are accepted.
    const MAJOR: i32 = 4;
    const MINOR: i32 = 6;
    const MINOR_OLDEST: i32 = 4;

    const SCOPE_USER: u32 = 0;
    const SHARE_SHARED: u32 = 2;
    const PROTOCOL_ANY: u32 = 3;
    const LEAVE_CARD: u32 = 0;
    const SUCCESS: u32 = 0;
    const SHARING_VIOLATION: u32 = 0x8010_000B;
    const SERVICE_STOPPED: u32 = 0x8010_001E;
    const NO_SMARTCARD: u32 = 0x8010_000C;

    const READER_NAME: usize = 128;
    const ATR: usize = 33;
    /// readerName, eventCounter, readerState, readerSharing, cardAtr (+3 to
    /// align), cardAtrLength, cardProtocol
    const READER_STATE: usize = READER_NAME + 12 + ATR + 3 + 8;
    /// reader entries a 4.5-or-older server sends
    const READERS_OLD: usize = 16;
    const MAX_ANSWER: u32 = 4 + 3 + (1 << 16) + 3 + 2;
    /// SCARD_IO_REQUEST: two `unsigned long`
    const IO_REQUEST: u32 = 2 * std::mem::size_of::<std::ffi::c_ulong>() as u32;

    const BUSY: &str = "another program is using the smart card (e.g. GnuPG's scdaemon: `gpgconf --kill scdaemon`); close it and try again";
    const TRIES: u32 = 40;
    const PAUSE: Duration = Duration::from_millis(250);

    pub(super) struct Card {
        sock: UnixStream,
        context: u32,
        card: i32,
        protocol: u32,
    }

    fn words(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|w| w.to_ne_bytes()).collect()
    }

    fn word(b: &[u8], i: usize) -> u32 {
        u32::from_ne_bytes(b[i * 4..i * 4 + 4].try_into().expect("4 bytes"))
    }

    fn failed(what: &str, rv: u32) -> String {
        match rv {
            SHARING_VIOLATION => BUSY.into(),
            NO_SMARTCARD => "no smart card in the reader (plugged in?)".into(),
            _ => format!("smart card service: {what} failed (code {rv:#010x})"),
        }
    }

    fn waiting(tries: u32) {
        if tries == 3 {
            eprintln!("(waiting for another program to release the smart card, e.g. GnuPG's scdaemon...)");
        }
    }

    impl Card {
        fn request(&mut self, command: u32, body: &[u8], answer: usize) -> Result<Vec<u8>, String> {
            let lost = |e: std::io::Error| format!("the smart card service closed the connection ({e})");
            let mut msg = words(&[body.len() as u32, command]);
            msg.extend_from_slice(body);
            self.sock.write_all(&msg).map_err(lost)?;
            let mut buf = vec![0u8; answer];
            self.sock.read_exact(&mut buf).map_err(lost)?;
            Ok(buf)
        }

        /// Opens the first card whose reader name contains `filter`: shared,
        /// in a transaction, so no other program talks to it until dropped.
        pub(super) fn open(filter: &str) -> Result<Self, String> {
            let path = std::env::var(SOCKET_ENV).unwrap_or_else(|_| SOCKET.into());
            let sock = UnixStream::connect(&path).map_err(|e| format!("the smart card service (pcscd) is not available at {path}: {e}"))?;
            let mut c = Self { sock, context: 0, card: 0, protocol: 0 };
            let minor = c.version().map_err(|e| {
                format!(
                    "{e}; pcscd lets only the user of the active desktop session use smart cards \
                     (not root, not a login over SSH)"
                )
            })?;
            let a = c.request(ESTABLISH_CONTEXT, &words(&[SCOPE_USER, 0, 0]), 12)?;
            if word(&a, 2) != SUCCESS {
                return Err(failed("establishing a context", word(&a, 2)));
            }
            c.context = word(&a, 1);
            let readers = c.readers(minor)?;
            let reader = readers
                .iter()
                .find(|r| r.contains(filter))
                .ok_or_else(|| format!("no smart card reader matching '{filter}' (plugged in?)"))?
                .clone();
            let mut tries = 0;
            loop {
                let mut name = [0u8; READER_NAME];
                let len = reader.len().min(READER_NAME - 1);
                name[..len].copy_from_slice(&reader.as_bytes()[..len]);
                let mut body = words(&[c.context]);
                body.extend_from_slice(&name);
                body.extend(words(&[SHARE_SHARED, PROTOCOL_ANY, 0, 0, 0]));
                let a = c.request(CONNECT, &body, 4 + READER_NAME + 20)?;
                let tail = &a[4 + READER_NAME..];
                match word(tail, 4) {
                    SUCCESS => {
                        c.card = word(tail, 2) as i32;
                        c.protocol = word(tail, 3);
                        break;
                    }
                    SHARING_VIOLATION if tries < TRIES => {
                        waiting(tries);
                        tries += 1;
                        std::thread::sleep(PAUSE);
                    }
                    rv => return Err(failed("connecting to the card", rv)),
                }
            }
            let mut tries = 0;
            loop {
                let a = c.request(BEGIN_TRANSACTION, &words(&[c.card as u32, 0]), 8)?;
                match word(&a, 1) {
                    SUCCESS => break,
                    SHARING_VIOLATION if tries < TRIES => {
                        waiting(tries);
                        tries += 1;
                        std::thread::sleep(PAUSE);
                    }
                    rv => return Err(failed("reserving the card", rv)),
                }
            }
            Ok(c)
        }

        /// The version handshake; returns the protocol minor both speak.
        fn version(&mut self) -> Result<i32, String> {
            let mut ours = (MAJOR, MINOR);
            loop {
                let a = self.request(VERSION, &words(&[ours.0 as u32, ours.1 as u32, 0]), 12)?;
                let (major, minor, rv) = (word(&a, 0) as i32, word(&a, 1) as i32, word(&a, 2));
                if rv == SUCCESS {
                    return Ok(ours.1.min(minor));
                }
                // an older server: speak its version if it is one we know
                if rv == SERVICE_STOPPED && major == MAJOR && (MINOR_OLDEST..MINOR).contains(&minor) && ours.1 != minor {
                    ours = (major, minor);
                    continue;
                }
                return Err(format!("the smart card service speaks protocol {major}.{minor}, this program {MAJOR}.{MINOR}"));
            }
        }

        /// The names of the readers pcscd knows.
        fn readers(&mut self, minor: i32) -> Result<Vec<String>, String> {
            let count = if minor >= 6 {
                let n = self.request(GET_READERS_STATE_SIZE, &[], 4)?;
                let n = word(&n, 0) as usize;
                self.sock.write_all(&words(&[0, GET_READERS_STATE_ARRAY])).map_err(|e| format!("the smart card service closed the connection ({e})"))?;
                n
            } else {
                self.sock.write_all(&words(&[0, GET_READERS_STATE])).map_err(|e| format!("the smart card service closed the connection ({e})"))?;
                READERS_OLD
            };
            let mut all = vec![0u8; count * READER_STATE];
            self.sock.read_exact(&mut all).map_err(|e| format!("the smart card service closed the connection ({e})"))?;
            Ok(all
                .chunks(READER_STATE)
                .filter_map(|e| {
                    let name = &e[..READER_NAME];
                    let end = name.iter().position(|b| *b == 0).unwrap_or(READER_NAME);
                    (end > 0).then(|| String::from_utf8_lossy(&name[..end]).into_owned())
                })
                .collect())
        }

        /// Sends one APDU; returns the raw answer (data + status word).
        pub(super) fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, String> {
            let lost = |e: std::io::Error| format!("the smart card service closed the connection ({e})");
            let head = words(&[self.card as u32, self.protocol, IO_REQUEST, apdu.len() as u32, PROTOCOL_ANY, IO_REQUEST, MAX_ANSWER, 0]);
            let mut msg = words(&[head.len() as u32, TRANSMIT]);
            msg.extend_from_slice(&head);
            msg.extend_from_slice(apdu);
            self.sock.write_all(&msg).map_err(lost)?;
            let mut a = [0u8; 32];
            self.sock.read_exact(&mut a).map_err(lost)?;
            let rv = word(&a, 7);
            if rv != SUCCESS {
                return Err(failed("talking to the card", rv));
            }
            let mut answer = vec![0u8; word(&a, 6) as usize];
            self.sock.read_exact(&mut answer).map_err(lost)?;
            Ok(answer)
        }
    }

    impl Drop for Card {
        /// Ends the transaction, leaves the card as it is, frees the context.
        fn drop(&mut self) {
            if self.card != 0 {
                let _ = self.request(END_TRANSACTION, &words(&[self.card as u32, LEAVE_CARD, 0]), 12);
                let _ = self.request(DISCONNECT, &words(&[self.card as u32, LEAVE_CARD, 0]), 12);
            }
            if self.context != 0 {
                let _ = self.request(RELEASE_CONTEXT, &words(&[self.context, 0]), 8);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_wire_sizes_match_pcsc_lite() {
            assert_eq!(READER_STATE, 184, "readerName[128], 3 x u32, cardAtr[33] + padding, 2 x u32");
            assert_eq!(MAX_ANSWER, 65548);
            assert_eq!(IO_REQUEST as usize, 2 * std::mem::size_of::<std::ffi::c_ulong>());
            assert_eq!(words(&[1, 0x8010_000B]), [1u32.to_ne_bytes(), 0x8010_000Bu32.to_ne_bytes()].concat());
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
impl Session {
    pub fn open(_filter: &str) -> Result<Self, String> {
        Err("smart card access is not built into this version yet (Windows and macOS)".into())
    }

    pub fn transmit(&self, _apdu: &[u8]) -> Result<Vec<u8>, String> {
        Err("smart card access is not built into this version yet".into())
    }
}

//! Smart card sessions for plugins (host API 1.4): APDUs through the
//! operating system's smart card service (PC/SC: winscard on Windows, the
//! PCSC framework on macOS), no admin rights needed.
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

#[cfg(not(any(windows, target_os = "macos")))]
impl Session {
    pub fn open(_filter: &str) -> Result<Self, String> {
        Err("smart card access is not built into this version yet (Windows and macOS)".into())
    }

    pub fn transmit(&self, _apdu: &[u8]) -> Result<Vec<u8>, String> {
        Err("smart card access is not built into this version yet".into())
    }
}

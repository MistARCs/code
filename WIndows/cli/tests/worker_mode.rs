//! The hidden worker mode of the real program (and, by being an
//! integration test, the program is built for the unit tests that start
//! workers).

use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn message(payload: &[u8]) -> Vec<u8> {
    let mut m = (payload.len() as u32).to_le_bytes().to_vec();
    m.extend_from_slice(payload);
    m
}

#[test]
fn the_program_answers_as_a_worker_and_refuses_another_version() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mistarcs"))
        .arg("worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut hello = vec![1u8];
    hello.extend_from_slice(b"MSTW");
    hello.extend_from_slice(&99u32.to_le_bytes());
    stdin.write_all(&message(&hello)).unwrap();
    let mut len = [0u8; 4];
    stdout.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; u32::from_le_bytes(len) as usize];
    stdout.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 1, "another protocol version is refused");
    assert!(String::from_utf8_lossy(&reply).contains("another version"));
    drop(stdin);
    assert!(child.wait().unwrap().success(), "the worker ends when its input closes");
}

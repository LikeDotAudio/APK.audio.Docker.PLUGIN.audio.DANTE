// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The loopback "device" the UDP and mock tests talk to, and the ARC-shaped
//! packet they send it. `#[cfg(test)]` only.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub(super) const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A 10-byte ARC-shaped packet: protocol, length, txn, opcode, result.
pub(super) fn packet(txn: u16, opcode: u16) -> Vec<u8> {
    let mut p = vec![0x27, 0xFF, 0x00, 0x0A];
    p.extend_from_slice(&txn.to_be_bytes());
    p.extend_from_slice(&opcode.to_be_bytes());
    p.extend_from_slice(&[0x00, 0x00]);
    p
}

/// What the loopback "device" does with each request it receives.
#[derive(Clone, Copy)]
pub(super) enum Behaviour {
    /// Echo with result=success.
    Echo,
    /// Send two strays (wrong txn; then garbage too short) before the answer.
    StraysFirst,
    /// Swallow the first request, answer the resend.
    DropFirst,
    /// Never answer.
    Silent,
    /// Wait `ms` then echo — used to interleave concurrent requests.
    Delay(u64),
}

/// A UDP "device" on 127.0.0.1:ephemeral. Returns its port and a channel of
/// every request it saw.
pub(super) fn device(behaviour: Behaviour) -> (u16, mpsc::Receiver<Vec<u8>>) {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind device");
    let port = sock.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut seen = 0u32;
        sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            seen += 1;
            let req = buf[..n].to_vec();
            if tx.send(req.clone()).is_err() {
                return;
            }
            let mut reply = req.clone();
            if reply.len() >= 10 {
                reply[8..10].copy_from_slice(&1u16.to_be_bytes());
            }
            match behaviour {
                Behaviour::Echo => {}
                Behaviour::StraysFirst => {
                    let mut stray = reply.clone();
                    stray[4] ^= 0xFF;
                    sock.send_to(&stray, from).ok();
                    sock.send_to(&[1, 2, 3], from).ok();
                }
                Behaviour::DropFirst if seen == 1 => continue,
                Behaviour::DropFirst => {}
                Behaviour::Silent => continue,
                Behaviour::Delay(ms) => {
                    let s = sock.try_clone().expect("clone");
                    thread::spawn(move || {
                        thread::sleep(Duration::from_millis(ms));
                        s.send_to(&reply, from).ok();
                    });
                    continue;
                }
            }
            sock.send_to(&reply, from).ok();
        }
    });
    (port, rx)
}

// SPDX-License-Identifier: Apache-2.0
//! The character device, made with CUSE (`include/uapi/linux/fuse.h`, native byte order).
//!
//! One request at a time: a command runs inside the `write`, so its response is ready for the
//! `read`. Polling is left unimplemented, which means always ready.

use crate::tpm::{Client, Tpm};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Read, Write};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;

const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const RELEASE: u32 = 18;
const INTERRUPT: u32 = 36;
const CUSE_INIT: u32 = 4096;

const EINVAL: i32 = 22;
const ENFILE: i32 = 23;
const ENOSYS: i32 = 38;

const IN_HEADER: usize = 40;
const RW_HEADER: usize = 40;
/// Larger than a command, so that one too long arrives whole and is refused.
const MAX_WRITE: usize = 4 * TPM_MAX_COMMAND_SIZE;
const MAX_CLIENTS: usize = 256;

type Clients = HashMap<u64, (Client, Vec<u8>)>; // what each has loaded, and its unread response

/// Serves `/dev/<name>` until the kernel hangs up. `ready` is called once it exists.
pub fn serve(tpm: Tpm, name: &str, ready: impl Fn()) -> io::Result<()> {
    let mut cuse = OpenOptions::new().read(true).write(true).open("/dev/cuse")?;
    let (mut clients, mut next) = (Clients::new(), 0);
    let mut buf = vec![0; MAX_WRITE + 8192];
    loop {
        let n = match cuse.read(&mut buf) {
            Ok(n) if n >= IN_HEADER => n,
            Ok(_) => return Err(ErrorKind::UnexpectedEof.into()),
            // NotFound: the request was called off before it was read.
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::NotFound) => continue,
            Err(e) => return Err(e),
        };
        let (opcode, arg) = (u32_at(&buf, 4), &buf[IN_HEADER..n]);
        let answer = match opcode {
            INTERRUPT => continue, // wants no answer; commands are short, and finish
            CUSE_INIT if arg.len() >= 8 => Ok(init(arg, name)),
            OPEN if clients.len() >= MAX_CLIENTS => Err(ENFILE),
            OPEN => {
                next += 1;
                clients.insert(next, Default::default());
                Ok([next.to_ne_bytes(), [0; 8]].concat()) // the file handle, flags
            }
            READ | WRITE if arg.len() >= RW_HEADER => transfer(&tpm, &mut clients, opcode, arg).ok_or(EINVAL),
            RELEASE if arg.len() >= 8 => {
                clients.remove(&u64_at(arg, 0));
                Ok(vec![])
            }
            CUSE_INIT | READ | WRITE | RELEASE => Err(EINVAL),
            _ => Err(ENOSYS),
        };
        let (error, body) = answer.map_or_else(|e| (-e, vec![]), |body| (0, body));
        let size = 16 + body.len() as u32;
        match cuse.write_all(&[&size.to_ne_bytes(), &error.to_ne_bytes(), &buf[8..16], &body].concat()) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e), // NotFound: nobody waits for it now
            _ => {}
        }
        if opcode == CUSE_INIT {
            ready();
        }
    }
}

fn init(arg: &[u8], name: &str) -> Vec<u8> {
    // major, minor, unused, flags, max_read, max_write, the device's number (0: any) in two; 10 spare
    let head = [u32_at(arg, 0), u32_at(arg, 4), 0, 0, TPM_MAX_COMMAND_SIZE as u32, MAX_WRITE as u32, 0, 0];
    let mut out: Vec<u8> = head.iter().chain(&[0; 10]).flat_map(|v| v.to_ne_bytes()).collect();
    out.extend_from_slice(format!("DEVNAME={name}\0").as_bytes());
    out
}

fn transfer(tpm: &Tpm, clients: &mut Clients, opcode: u32, arg: &[u8]) -> Option<Vec<u8>> {
    let (client, response) = clients.get_mut(&u64_at(arg, 0))?;
    if opcode == READ {
        let n = response.len().min(u32_at(arg, 16) as usize);
        return Some(response.drain(..n).collect());
    }
    let command = &arg[RW_HEADER..];
    if !(10..=TPM_MAX_COMMAND_SIZE).contains(&command.len()) {
        return None;
    }
    *response = tpm.run(client, command);
    Some([command.len() as u32, 0].iter().flat_map(|v| v.to_ne_bytes()).collect())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(b[at..at + 8].try_into().unwrap())
}

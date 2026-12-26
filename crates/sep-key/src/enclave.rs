// SPDX-License-Identifier: Apache-2.0
//! The ioctls of `include/uapi/linux/apple-sep.h` in the Aurora kernel.

use p256::ecdsa::{Signature, VerifyingKey};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;

const HANDLE_MAX: usize = 2048;

#[repr(C)]
struct KeyArg {
    flags: u32, // 0: no Touch ID needed to sign
    handle_len: u32,
    public_key: [u8; 65],
    reserved: [u8; 3],
    handle: [u8; HANDLE_MAX],
}

#[repr(C)]
struct SignArg {
    flags: u32,
    handle_len: u32,
    digest: [u8; 32],
    signature_len: u32,
    signature: [u8; 72],
    handle: [u8; HANDLE_MAX],
}

// The size is part of the request number, so a kernel with other structs answers ENOTTY.
nix::ioctl_readwrite!(sep_key_create, 0xB1, 0x21, KeyArg);
nix::ioctl_readwrite!(sep_key_sign, 0xB1, 0x22, SignArg);
nix::ioctl_readwrite!(sep_key_public, 0xB1, 0x23, KeyArg);

pub struct Enclave(File);

impl Enclave {
    pub fn open() -> io::Result<Self> {
        OpenOptions::new().read(true).write(true).open("/dev/sep-key").map(Self)
    }

    /// A new key: its handle and public half. The kernel allows this to root only.
    pub fn create(&self) -> io::Result<(Vec<u8>, VerifyingKey)> {
        let mut arg = key_arg(&[])?;
        // SAFETY: the kernel reads and writes exactly one KeyArg.
        unsafe { sep_key_create(self.0.as_raw_fd(), &mut arg) }?;
        let handle = arg.handle.get(..arg.handle_len as usize).ok_or(io::ErrorKind::InvalidData)?;
        Ok((handle.to_vec(), point(&arg)?))
    }

    pub fn public(&self, handle: &[u8]) -> io::Result<VerifyingKey> {
        let mut arg = key_arg(handle)?;
        // SAFETY: as above.
        unsafe { sep_key_public(self.0.as_raw_fd(), &mut arg) }?;
        point(&arg)
    }

    pub fn sign(&self, handle: &[u8], digest: &[u8; 32]) -> io::Result<Signature> {
        let KeyArg { handle_len, handle, .. } = key_arg(handle)?;
        let mut arg = SignArg { flags: 0, handle_len, digest: *digest, signature_len: 0, signature: [0; 72], handle };
        // SAFETY: the kernel reads and writes exactly one SignArg.
        unsafe { sep_key_sign(self.0.as_raw_fd(), &mut arg) }?;
        let der = arg.signature.get(..arg.signature_len as usize).ok_or(io::ErrorKind::InvalidData)?;
        Signature::from_der(der).map_err(io::Error::other)
    }
}

fn key_arg(handle: &[u8]) -> io::Result<KeyArg> {
    let mut arg = KeyArg {
        flags: 0,
        handle_len: handle.len() as u32,
        public_key: [0; 65],
        reserved: [0; 3],
        handle: [0; HANDLE_MAX],
    };
    arg.handle.get_mut(..handle.len()).ok_or(io::ErrorKind::InvalidInput)?.copy_from_slice(handle);
    Ok(arg)
}

fn point(arg: &KeyArg) -> io::Result<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(&arg.public_key).map_err(io::Error::other)
}

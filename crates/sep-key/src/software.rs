// SPDX-License-Identifier: Apache-2.0
//! A stand-in for the enclave, for tests on any machine.

use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::hazmat::PrehashSigner};
use p256::elliptic_curve::Generate;
use std::io;

pub struct Enclave;

impl Enclave {
    pub fn open() -> io::Result<Self> {
        eprintln!("WARNING: built with software keys, for tests only");
        Ok(Self)
    }

    pub fn create(&self) -> io::Result<(Vec<u8>, VerifyingKey)> {
        let key = SigningKey::generate();
        Ok((key.to_bytes().to_vec(), *key.verifying_key()))
    }

    pub fn public(&self, handle: &[u8]) -> io::Result<VerifyingKey> {
        Ok(*key(handle)?.verifying_key())
    }

    pub fn sign(&self, handle: &[u8], digest: &[u8; 32]) -> io::Result<Signature> {
        key(handle)?.sign_prehash(digest).map_err(io::Error::other)
    }
}

fn key(handle: &[u8]) -> io::Result<SigningKey> {
    SigningKey::from_slice(handle).map_err(io::Error::other)
}

// SPDX-License-Identifier: Apache-2.0
//! The state folder: which key each `CreatePrimary` template stands for, and a MAC key.
//!
//! A chip derives its primary keys from a seed. The enclave only makes random ones, so the first
//! use of a template makes a key and a file keeps it. Deleting the folder is `tpm2_clear`.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{self, Error, ErrorKind, Write};
use std::path::PathBuf;

const MAX_FILES: usize = 64;

pub struct Store {
    dir: PathBuf,
    mac: Hmac<Sha256>,
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        let key = get_or_create(&dir, "mac", || {
            let mut key = vec![0; 32];
            getrandom::fill(&mut key)?;
            Ok(key)
        })?;
        Ok(Self { dir, mac: Hmac::new_from_slice(&key).map_err(Error::other)? })
    }

    /// The contents of file `name`, from `make` the first time. An unreadable file is an error,
    /// never replaced: that would silently be another identity.
    pub fn get_or_create(&self, name: &str, make: impl FnOnce() -> io::Result<Vec<u8>>) -> io::Result<Vec<u8>> {
        get_or_create(&self.dir, name, make)
    }

    /// `handle` with a MAC in front. The service is root, so it must use only handles it made: the
    /// kernel would let it use those of any user.
    pub fn wrap(&self, handle: &[u8]) -> Vec<u8> {
        let tag = self.mac.clone().chain_update(handle).finalize().into_bytes();
        [&tag, handle].concat()
    }

    pub fn unwrap<'a>(&self, blob: &'a [u8]) -> Option<&'a [u8]> {
        let (tag, handle) = blob.split_at_checked(32)?;
        self.mac.clone().chain_update(handle).verify_slice(tag).ok()?;
        Some(handle)
    }
}

fn get_or_create(dir: &PathBuf, name: &str, make: impl FnOnce() -> io::Result<Vec<u8>>) -> io::Result<Vec<u8>> {
    let path = dir.join(name);
    match fs::read(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        done => return done,
    }
    if fs::read_dir(dir)?.count() >= MAX_FILES {
        return Err(ErrorKind::QuotaExceeded.into());
    }
    let data = make()?;
    // Whole or not at all, also through a power cut.
    let new = dir.join("new");
    let mut file = File::create(&new)?;
    file.write_all(&data)?;
    file.sync_all()?;
    fs::rename(&new, &path)?;
    File::open(dir)?.sync_all()?;
    Ok(data)
}

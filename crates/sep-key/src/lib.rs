// SPDX-License-Identifier: Apache-2.0
//! P-256 signing keys in the Secure Enclave, through Aurora Linux's `/dev/sep-key`.
//!
//! A key is an opaque handle, wrapped by the enclave: it works on the Mac and the Linux
//! installation that made it, and nowhere else.

#[cfg_attr(feature = "software", path = "software.rs")]
mod enclave;
pub use enclave::Enclave;

/// Where a user's client certificates are: `<name>.crt` (PEM) beside `<name>.key` (the handle).
pub fn cert_dir() -> std::io::Result<std::path::PathBuf> {
    let home = std::env::home_dir().ok_or(std::io::ErrorKind::NotFound)?;
    Ok(home.join(".local/share/septpm"))
}

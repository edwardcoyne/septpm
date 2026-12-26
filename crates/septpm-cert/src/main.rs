// SPDX-License-Identifier: Apache-2.0
//! Makes a key in the Secure Enclave and prints a certificate request (PKCS#10) for it.

use rcgen::{CertificateParams, DistinguishedName, DnType, PublicKeyData, SignatureAlgorithm, SigningKey};
use sep_key::Enclave;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{Write, stdout};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::process::{Command, Stdio};

const USAGE: &str = "usage: septpm-cert NAME [COMMON-NAME] > NAME.csr
Then save the certificate as NAME.crt beside NAME.key.";
/// Only root may make a key, so this runs itself with sudo, for that alone.
const CREATE_KEY: &str = "--create-key";

struct Key {
    enclave: Enclave,
    handle: Vec<u8>,
    public: Vec<u8>,
}

impl PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature = self.enclave.sign(&self.handle, &Sha256::digest(message).into());
        Ok(signature.map_err(|_| rcgen::Error::RemoteKeyError)?.to_der().as_bytes().to_vec())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let name = match args.as_slice() {
        [flag] if flag == CREATE_KEY => return Ok(stdout().write_all(&Enclave::open()?.create()?.0)?),
        [name] | [name, _] if !name.starts_with('-') && !name.contains(['/', '.']) => name,
        _ => return Err(USAGE.into()),
    };
    let enclave = Enclave::open().map_err(|e| format!("/dev/sep-key: {e} (are you in group sep-key?)"))?;

    let dir = sep_key::cert_dir()?;
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let path = dir.join(name).with_extension("key");
    // Before the key is made, and never over another.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let sudo = Command::new("sudo").arg(std::env::current_exe()?).arg(CREATE_KEY).stderr(Stdio::inherit()).output()?;
    if !sudo.status.success() {
        std::fs::remove_file(&path)?;
        return Err("no key was made".into());
    }
    file.write_all(&sudo.stdout)?;
    file.sync_all()?;

    let public = enclave.public(&sudo.stdout)?.to_sec1_point(false).as_bytes().to_vec();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, args.last().unwrap_or(name).as_str());
    print!("{}", params.serialize_request(&Key { enclave, handle: sudo.stdout, public })?.pem()?);
    eprintln!("Save the certificate as {}", path.with_extension("crt").display());
    Ok(())
}

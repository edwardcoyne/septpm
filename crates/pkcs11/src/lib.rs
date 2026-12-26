// SPDX-License-Identifier: Apache-2.0
//! A PKCS#11 module for browsers: the certificates in [`sep_key::cert_dir`], with their keys in
//! the Secure Enclave. Google's native-pkcs11 is the module; this is its storage.

use native_pkcs11::FUNC_LIST;
use native_pkcs11_traits::{
    Backend, Certificate, KeyAlgorithm, KeySearchOptions, PrivateKey, PublicKey, Result, SignatureAlgorithm,
};
use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use pkcs11_sys::{CK_FUNCTION_LIST_PTR_PTR, CK_RV, CKR_ARGUMENTS_BAD, CKR_OK};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::{fs, io, path::Path};
use x509_cert::der::Encode;

/// # Safety
/// `list` is null or points to writable memory for a pointer, as PKCS#11 says.
#[allow(non_snake_case)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    native_pkcs11_traits::register_backend(Box::new(Store));
    // SAFETY: checked above.
    unsafe { *list = &raw mut FUNC_LIST };
    CKR_OK
}

struct Store;

/// A certificate with its enclave key, which plays all three PKCS#11 objects.
#[derive(Clone, Debug)]
struct Entry {
    label: String,
    certificate: Vec<u8>,
    public: VerifyingKey,
    handle: Vec<u8>,
}

/// All `<label>.crt` (PEM, the certificate first) that have a `<label>.key`. One that cannot be
/// read is skipped, so as not to hide the others.
fn entries() -> Result<Vec<Entry>> {
    let files = match fs::read_dir(sep_key::cert_dir()?) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        files => files?,
    };
    let paths = files.filter_map(|f| Some(f.ok()?.path())).filter(|p| p.extension().is_some_and(|e| e == "crt"));
    Ok(paths.filter_map(|p| entry(&p).inspect_err(|e| eprintln!("septpm-pkcs11: {}: {e}", p.display())).ok()).collect())
}

fn entry(path: &Path) -> Result<Entry> {
    let chain = x509_cert::Certificate::load_pem_chain(&fs::read(path)?)?;
    let certificate = chain.first().ok_or("no certificate")?;
    let point = certificate.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes();
    Ok(Entry {
        label: path.file_stem().unwrap_or_default().to_string_lossy().into(),
        certificate: certificate.to_der()?,
        public: VerifyingKey::from_sec1_bytes(point)?,
        handle: fs::read(path.with_extension("key"))?,
    })
}

fn find(query: KeySearchOptions) -> Result<Option<Entry>> {
    Ok(entries()?.into_iter().find(|e| match &query {
        KeySearchOptions::Id(id) => PublicKey::id(e) == *id,
        KeySearchOptions::Label(label) => e.label == *label,
    }))
}

impl Backend for Store {
    fn name(&self) -> String {
        "Secure Enclave".into()
    }
    fn find_all_certificates(&self) -> Result<Vec<Box<dyn Certificate>>> {
        Ok(entries()?.into_iter().map(|e| Box::new(e) as _).collect())
    }
    fn find_all_private_keys(&self) -> Result<Vec<Arc<dyn PrivateKey>>> {
        Ok(entries()?.into_iter().map(|e| Arc::new(e) as _).collect())
    }
    fn find_all_public_keys(&self) -> Result<Vec<Arc<dyn PublicKey>>> {
        Ok(entries()?.into_iter().map(|e| Arc::new(e) as _).collect())
    }
    fn find_private_key(&self, query: KeySearchOptions) -> Result<Option<Arc<dyn PrivateKey>>> {
        Ok(find(query)?.map(|e| Arc::new(e) as _))
    }
    fn find_public_key(&self, query: KeySearchOptions) -> Result<Option<Box<dyn PublicKey>>> {
        Ok(find(query)?.map(|e| Box::new(e) as _))
    }
    fn generate_key(&self, _: KeyAlgorithm, _: Option<&str>) -> Result<Arc<dyn PrivateKey>> {
        Err("make keys with septpm-cert".into())
    }
}

impl PrivateKey for Entry {
    fn id(&self) -> Vec<u8> {
        PublicKey::id(self)
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn sign(&self, algorithm: &SignatureAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        if !matches!(algorithm, SignatureAlgorithm::Ecdsa) {
            return Err("only ECDSA".into());
        }
        // ECDSA takes as many leading bits of a digest as the curve has.
        let digest = digest.first_chunk().ok_or("a digest shorter than SHA-256")?;
        Ok(sep_key::Enclave::open()?.sign(&self.handle, digest)?.to_bytes().to_vec())
    }
    fn delete(&self) {}
    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Ecc
    }
}

impl PublicKey for Entry {
    fn id(&self) -> Vec<u8> {
        Sha256::digest(PublicKey::to_der(self)).to_vec()
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn to_der(&self) -> Vec<u8> {
        self.public.to_sec1_point(false).as_bytes().to_vec()
    }
    fn verify(&self, _: &SignatureAlgorithm, digest: &[u8], signature: &[u8]) -> Result<()> {
        Ok(self.public.verify_prehash(digest, &Signature::from_slice(signature)?)?)
    }
    fn delete(self: Box<Self>) {}
    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Ecc
    }
}

impl Certificate for Entry {
    fn id(&self) -> Vec<u8> {
        PublicKey::id(self)
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn to_der(&self) -> Vec<u8> {
        self.certificate.clone()
    }
    fn public_key(&self) -> &dyn PublicKey {
        self
    }
    fn delete(self: Box<Self>) {}
}

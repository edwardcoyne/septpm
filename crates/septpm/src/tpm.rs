// SPDX-License-Identifier: Apache-2.0
//! The TPM: one command in, one response out (TPM 2.0 Library, Part 3).
//!
//! Signing keys are ECDSA P-256 and in the enclave. There are no passwords, policies, encrypted
//! sessions, PCRs or attestation; a command that asks for one is refused, never half obeyed.

use crate::store::Store;
use rsa::traits::PublicKeyParts;
use sep_key::Enclave;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use tpm2_protocol::basic::{TpmBuffer, TpmHandle, TpmList, TpmUint16, TpmUint32};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use tpm2_protocol::data::*;
use tpm2_protocol::frame::*;
// Not TpmSized: its `is_empty` counts the length prefix, and would hide the buffers' own.
use tpm2_protocol::{TpmError, TpmMarshal, TpmResult, TpmUnmarshal, TpmWriter};

/// How a client can tell this from a chip.
const MANUFACTURER: &[u8; 4] = b"E7SE";
const MAX_OBJECTS: usize = 16;
const TRANSIENT: u32 = 0x8000_0000;

type Result<T> = std::result::Result<T, TpmRcBase>;

struct Object {
    name: Vec<u8>,
    qualified_name: Vec<u8>,
    /// The enclave's handle; none for a storage key.
    key: Option<Vec<u8>>,
}

/// The objects of one opened device. As with the kernel's resource manager, nobody sees
/// another's, and they go when the device is closed.
#[derive(Default)]
pub struct Client(BTreeMap<u32, Object>);

pub struct Tpm {
    enclave: Enclave,
    store: Store,
}

impl Tpm {
    pub fn new(enclave: Enclave, store: Store) -> Self {
        Self { enclave, store }
    }

    /// Runs one command. The answer is always a well-formed response.
    pub fn run(&self, client: &mut Client, command: &[u8]) -> Vec<u8> {
        self.dispatch(client, command).unwrap_or_else(|rc| {
            let rc = TpmRc::try_from(rc.value()).unwrap_or(TpmRc::Fmt0(TpmRcBase::Failure));
            TpmResponse::status_frame(rc).to_vec()
        })
    }

    fn dispatch(&self, client: &mut Client, command: &[u8]) -> Result<Vec<u8>> {
        let command = TpmCommand::cast(command).map_err(|e| match e {
            TpmError::InvalidCc { .. } => TpmRcBase::CommandCode,
            TpmError::InvalidTag { .. } => TpmRcBase::BadTag,
            _ => TpmRcBase::CommandSize,
        })?;
        match command.cc().map_err(|_| TpmRcBase::CommandCode)? {
            TpmCc::CreatePrimary => respond(&self.create_primary(client, authorized(command)?)?, true),
            TpmCc::Create => respond(&self.create(client, authorized(command)?)?, true),
            TpmCc::Load => respond(&self.load(client, authorized(command)?)?, true),
            TpmCc::Sign => respond(&self.sign(client, authorized(command)?)?, true),
            TpmCc::FlushContext => {
                let c: TpmFlushContextCommand = parse(command)?;
                client.0.remove(&c.flush_handle.value()).ok_or(TpmRcBase::Handle)?;
                respond(&TpmFlushContextResponse { handles: [] }, false)
            }
            TpmCc::GetCapability => respond(&capability(parse(command)?)?, false),
            _ => Err(TpmRcBase::CommandCode),
        }
    }

    fn create_primary(&self, client: &mut Client, c: TpmCreatePrimaryCommand) -> Result<TpmCreatePrimaryResponse> {
        if c.handles[0].value() != TpmRh::Owner.value() {
            return Err(TpmRcBase::Hierarchy); // endorsement would claim a maker's certificate
        }
        no_secrets(&c.in_sensitive)?;
        let mut public = c.in_public.inner;
        let signing = is_signing(&public)?;
        // Of the whole template, as a chip's derivation would be.
        let id: String = Sha256::digest(bytes(&public)?).iter().map(|b| format!("{b:02x}")).collect();
        let kept = self.store.get_or_create(&id, || if signing { Ok(self.enclave.create()?.0) } else { rsa_modulus() });
        let kept = kept.map_err(|e| failed("CreatePrimary", e))?;
        if signing {
            public.unique = point(&self.enclave.public(&kept).map_err(|e| failed("CreatePrimary", e))?)?;
        } else {
            public.unique = TpmuPublicId::Rsa(buffer(&kept)?);
        }
        let owner = TpmRh::Owner.value().to_be_bytes();
        let (creation_data, creation_hash, creation_ticket) =
            creation(TpmAlgId::Null, &owner, &owner, c.outside_info, &c.creation_pcr)?;
        let (handle, name) = client.add(&public, &owner, signing.then_some(kept))?;
        Ok(TpmCreatePrimaryResponse {
            handles: [handle],
            out_public: public.into(),
            creation_data,
            creation_hash,
            creation_ticket,
            name,
        })
    }

    fn create(&self, client: &Client, c: TpmCreateCommand) -> Result<TpmCreateResponse> {
        let parent = client.parent(c.handles[0])?;
        no_secrets(&c.in_sensitive)?;
        let mut public = c.in_public.inner;
        if !is_signing(&public)? {
            return Err(TpmRcBase::Type); // storage keys are primaries
        }
        let (creation_data, creation_hash, creation_ticket) =
            creation(TpmAlgId::Sha256, &parent.name, &parent.qualified_name, c.outside_info, &c.creation_pcr)?;
        let (key, verifying) = self.enclave.create().map_err(|e| failed("Create", e))?;
        public.unique = point(&verifying)?;
        let mut out_private = Tpm2bPrivate::default();
        out_private.try_extend_from_slice(&self.store.wrap(&key)).map_err(|_| TpmRcBase::Failure)?;
        Ok(TpmCreateResponse {
            handles: [],
            out_private,
            out_public: public.into(),
            creation_data,
            creation_hash,
            creation_ticket,
        })
    }

    fn load(&self, client: &mut Client, c: TpmLoadCommand) -> Result<TpmLoadResponse> {
        let parent = client.parent(c.handles[0])?.qualified_name.clone();
        let public = c.in_public.inner;
        if !is_signing(&public)? {
            return Err(TpmRcBase::Type);
        }
        let key = self.store.unwrap(&c.in_private).ok_or(TpmRcBase::Integrity)?;
        let verifying = self.enclave.public(key).map_err(|e| failed("Load", e))?;
        if public.unique != point(&verifying)? {
            return Err(TpmRcBase::Binding);
        }
        let (handle, name) = client.add(&public, &parent, Some(key.to_vec()))?;
        Ok(TpmLoadResponse { handles: [handle], name })
    }

    fn sign(&self, client: &Client, c: TpmSignCommand) -> Result<TpmSignResponse> {
        let key = client.get(c.handles[0])?.key.as_ref().ok_or(TpmRcBase::Key)?;
        // The validation ticket is for restricted keys, and there are none that sign.
        let ecdsa = TpmtSigScheme { scheme: TpmAlgId::Ecdsa, details: TpmuSigScheme::Hash(SHA256) };
        if c.in_scheme != ecdsa {
            return Err(TpmRcBase::Scheme);
        }
        let digest = (&*c.digest).try_into().map_err(|_| TpmRcBase::Size)?;
        let (r, s) = self.enclave.sign(key, digest).map_err(|e| failed("Sign", e))?.split_bytes();
        let signature = TpmsSignatureEcc { hash: TpmAlgId::Sha256, signature_r: buffer(&r)?, signature_s: buffer(&s)? };
        let signature = TpmtSignature { sig_alg: TpmAlgId::Ecdsa, signature: TpmuSignature::Ecdsa(signature) };
        Ok(TpmSignResponse { handles: [], signature })
    }
}

impl Client {
    fn get(&self, handle: TpmHandle) -> Result<&Object> {
        self.0.get(&handle.value()).ok_or(TpmRcBase::Handle)
    }

    fn parent(&self, handle: TpmHandle) -> Result<&Object> {
        self.get(handle).and_then(|o| if o.key.is_none() { Ok(o) } else { Err(TpmRcBase::Type) })
    }

    fn add(&mut self, public: &TpmtPublic, parent: &[u8], key: Option<Vec<u8>>) -> Result<(TpmHandle, Tpm2bName)> {
        let handle = (TRANSIENT..).find(|h| !self.0.contains_key(h)).ok_or(TpmRcBase::ObjectMemory)?;
        if self.0.len() >= MAX_OBJECTS {
            return Err(TpmRcBase::ObjectMemory);
        }
        let name = name(&bytes(public)?);
        let qualified_name = self::name(&[parent, &name].concat());
        let out = buffer(&name)?;
        self.0.insert(handle, Object { name, qualified_name, key });
        Ok((TpmHandle::new(handle), out))
    }
}

const SHA256: TpmsSchemeHash = TpmsSchemeHash { hash_alg: TpmAlgId::Sha256 };

/// Whether a template is for a signing key (true) or a storage key (false). Any other is refused.
fn is_signing(public: &TpmtPublic) -> Result<bool> {
    if public.name_alg != TpmAlgId::Sha256 {
        return Err(TpmRcBase::Hash);
    }
    if !public.auth_policy.is_empty() {
        return Err(TpmRcBase::Policy);
    }
    let common = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH;
    // NO_DA is about wrong passwords, and there are no passwords.
    let attributes = public.object_attributes | TpmaObject::NO_DA;
    let (signing, usage) = match &public.parameters {
        TpmuPublicParms::Ecc(p) => {
            if p.curve_id != TpmEccCurve::NistP256 {
                return Err(TpmRcBase::Curve);
            }
            let ecdsa = TpmtEccScheme { scheme: TpmAlgId::Ecdsa, details: TpmuAsymScheme::Hash(SHA256) };
            let null = TpmsEccParms { curve_id: TpmEccCurve::NistP256, ..null_ecc() };
            if *p != null && *p != (TpmsEccParms { scheme: ecdsa, ..null }) {
                return Err(TpmRcBase::Scheme);
            }
            (true, TpmaObject::SIGN_ENCRYPT)
        }
        TpmuPublicParms::Rsa(p) => {
            let aes128_cfb = TpmtSymDefObject {
                algorithm: TpmAlgId::Aes,
                key_bits: TpmuSymKeyBits::Aes(TpmUint16::new(128)),
                mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
            };
            let null = TpmtRsaScheme { scheme: TpmAlgId::Null, details: TpmuAsymScheme::Null };
            if p.symmetric != aes128_cfb || p.scheme != null || !matches!(p.exponent.value(), 0 | 65537) {
                return Err(TpmRcBase::Asymmetric);
            }
            if p.key_bits.value() != 2048 {
                return Err(TpmRcBase::KeySize);
            }
            (false, TpmaObject::RESTRICTED | TpmaObject::DECRYPT)
        }
        _ => return Err(TpmRcBase::Type),
    };
    if attributes != common | usage | TpmaObject::NO_DA {
        return Err(TpmRcBase::Attributes);
    }
    Ok(signing)
}

fn null_ecc() -> TpmsEccParms {
    TpmsEccParms {
        symmetric: TpmtSymDefObject {
            algorithm: TpmAlgId::Null,
            key_bits: TpmuSymKeyBits::Null,
            mode: TpmuSymMode::Null,
        },
        scheme: TpmtEccScheme { scheme: TpmAlgId::Null, details: TpmuAsymScheme::Null },
        curve_id: TpmEccCurve::NistP256,
        kdf: TpmtKdfScheme { scheme: TpmAlgId::Null, details: TpmuKdfScheme::Null },
    }
}

/// Clients such as Fleet want an RSA storage key above their signing key. Nothing here ever
/// decrypts with it, as the enclave wraps the keys itself, so its private half is not kept.
fn rsa_modulus() -> io::Result<Vec<u8>> {
    let mut rng = rsa::rand_core::UnwrapErr(getrandom::SysRng);
    let key = rsa::PrivateKey::new(&mut rng, 2048).map_err(io::Error::other)?;
    Ok(key.n().to_be_bytes().to_vec())
}

fn capability(c: TpmGetCapabilityCommand) -> Result<TpmGetCapabilityResponse> {
    if c.cap != TpmCap::TpmProperties {
        return Err(TpmRcBase::Value);
    }
    let all = [(TpmPt::FamilyIndicator, b"2.0\0"), (TpmPt::Manufacturer, MANUFACTURER)];
    let mut found = all.iter().filter(|p| p.0.value() >= c.property.value());
    let mut list = TpmList::new();
    for (property, value) in found.by_ref().take(c.property_count.value() as usize) {
        let item = TpmsTaggedProperty { property: *property, value: TpmUint32::new(u32::from_be_bytes(**value)) };
        list.try_push(item).map_err(|_| TpmRcBase::Failure)?;
    }
    let capability_data = TpmsCapabilityData { capability: c.cap, data: TpmuCapabilities::TpmProperties(list) };
    Ok(TpmGetCapabilityResponse { handles: [], more_data: TpmiYesNo(found.next().is_some()), capability_data })
}

/// creationData, its hash, and an empty ticket: there is no command that would check one.
fn creation(
    parent_name_alg: TpmAlgId,
    parent_name: &[u8],
    parent_qualified_name: &[u8],
    outside_info: Tpm2bData,
    pcrs: &TpmlPcrSelection,
) -> Result<(Tpm2bCreationData, Tpm2bDigest, TpmtTkCreation)> {
    if !pcrs.is_empty() {
        return Err(TpmRcBase::Pcr);
    }
    let data = TpmsCreationData {
        pcr_select: TpmList::new(),
        pcr_digest: buffer(&Sha256::digest([]))?,
        locality: TpmaLocality::LOC_ZERO,
        parent_name_alg,
        parent_name: buffer(parent_name)?,
        parent_qualified_name: buffer(parent_qualified_name)?,
        outside_info,
    };
    let hash = buffer(&Sha256::digest(bytes(&data)?))?;
    let ticket = TpmtTkCreation { tag: TpmSt::Creation, hierarchy: TpmRh::Null, digest: TpmBuffer::new() };
    Ok((data.into(), hash, ticket))
}

/// A command whose one authorization is the empty password, as no key here has another.
fn authorized<C: TpmUnmarshalBody>(command: &TpmCommand) -> Result<C> {
    let area = command.auth_area().map_err(|_| TpmRcBase::AuthSize)?;
    if area.is_empty() {
        return Err(TpmRcBase::AuthMissing);
    }
    let (auth, rest) = TpmsAuthCommand::unmarshal(area).map_err(|_| TpmRcBase::AuthSize)?;
    if auth.session_handle.value() != TpmRh::Pw.value() || !rest.is_empty() {
        return Err(TpmRcBase::AuthType);
    }
    if !auth.hmac.is_empty() {
        return Err(TpmRcBase::BadAuth);
    }
    parse(command)
}

fn parse<C: TpmUnmarshalBody>(command: &TpmCommand) -> Result<C> {
    command.unmarshal().map_err(|_| TpmRcBase::Size)
}

fn respond(response: &impl TpmFrame, authorized: bool) -> Result<Vec<u8>> {
    let auth = TpmsAuthResponse { session_attributes: TpmaSession::CONTINUE_SESSION, ..Default::default() };
    let auth = if authorized { &[auth][..] } else { &[] };
    marshal(|w| tpm_marshal_response(response, TpmRc::Fmt0(TpmRcBase::Success), auth, w))
}

/// Refuses a password, which would protect nothing from root, and data to seal.
fn no_secrets(s: &Tpm2bSensitiveCreate) -> Result<()> {
    if s.user_auth.is_empty() && s.data.is_empty() { Ok(()) } else { Err(TpmRcBase::Value) }
}

fn name(data: &[u8]) -> Vec<u8> {
    [&TpmAlgId::Sha256.value().to_be_bytes()[..], &Sha256::digest(data)].concat()
}

fn point(key: &p256::ecdsa::VerifyingKey) -> Result<TpmuPublicId> {
    let sec1 = key.to_sec1_point(false);
    let (x, y) = sec1.as_bytes()[1..].split_at(32);
    Ok(TpmuPublicId::Ecc(TpmsEccPoint { x: buffer(x)?, y: buffer(y)? }))
}

fn buffer<const N: usize>(data: &[u8]) -> Result<TpmBuffer<N>> {
    let mut buffer = TpmBuffer::new();
    buffer.try_extend_from_slice(data).map_err(|_| TpmRcBase::Size)?;
    Ok(buffer)
}

fn bytes(value: &impl TpmMarshal) -> Result<Vec<u8>> {
    marshal(|w| value.marshal(w))
}

fn marshal(write: impl FnOnce(&mut TpmWriter) -> TpmResult<()>) -> Result<Vec<u8>> {
    let mut out = [0; TPM_MAX_COMMAND_SIZE];
    let mut writer = TpmWriter::new(&mut out);
    write(&mut writer).map_err(|_| TpmRcBase::Failure)?;
    Ok(writer.as_bytes().to_vec())
}

fn failed(what: &str, e: io::Error) -> TpmRcBase {
    eprintln!("{what}: {e}");
    TpmRcBase::Failure
}

#[cfg(test)]
#[path = "tpm_test.rs"]
mod tests;

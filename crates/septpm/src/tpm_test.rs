// SPDX-License-Identifier: Apache-2.0
//! The commands as Fleet's agent sends them, over software keys.

use super::*;
use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use tempfile::TempDir;
use tpm2_protocol::basic::TpmSensitiveBuffer;

const OWNER: u32 = 0x4000_0001;

fn tpm(dir: &TempDir) -> Tpm {
    Tpm::new(Enclave::open().unwrap(), Store::open(dir.path()).unwrap())
}

fn secret<const N: usize>(data: &[u8]) -> TpmSensitiveBuffer<N> {
    let mut buffer = TpmSensitiveBuffer::default();
    buffer.try_extend_from_slice(data).unwrap();
    buffer
}

fn frame(command: &impl TpmFrame, password: Option<&[u8]>) -> Vec<u8> {
    let auth = password.map(|p| TpmsAuthCommand {
        session_handle: TpmHandle::new(TpmRh::Pw.value()),
        nonce: TpmBuffer::new(),
        session_attributes: TpmaSession::empty(),
        hmac: secret(p),
    });
    let tag = if auth.is_some() { TpmSt::Sessions } else { TpmSt::NoSessions };
    marshal(|w| tpm_marshal_command(command, tag, auth.as_slice(), w)).unwrap()
}

fn run<R: TpmUnmarshalBody>(tpm: &Tpm, client: &mut Client, command: &impl TpmFrame) -> std::result::Result<R, u32> {
    let needs_auth = command.handles() > 0;
    let out = tpm.run(client, &frame(command, needs_auth.then_some(b"")));
    let response = TpmResponse::cast(&out).unwrap();
    match response.rc().unwrap().value() {
        0 => Ok(response.unmarshal().unwrap()),
        rc => Err(rc),
    }
}

fn signing(curve_id: TpmEccCurve) -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Ecc,
        name_alg: TpmAlgId::Sha256,
        object_attributes: TpmaObject::from_bits_truncate(0x40072),
        auth_policy: TpmBuffer::new(),
        parameters: TpmuPublicParms::Ecc(TpmsEccParms { curve_id, ..null_ecc() }),
        unique: TpmuPublicId::Ecc(TpmsEccPoint::default()),
    }
}

fn storage() -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Rsa,
        object_attributes: TpmaObject::from_bits_truncate(0x30072),
        parameters: TpmuPublicParms::Rsa(TpmsRsaParms {
            symmetric: TpmtSymDefObject {
                algorithm: TpmAlgId::Aes,
                key_bits: TpmuSymKeyBits::Aes(TpmUint16::new(128)),
                mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
            },
            scheme: TpmtRsaScheme { scheme: TpmAlgId::Null, details: TpmuAsymScheme::Null },
            key_bits: TpmUint16::new(2048),
            exponent: TpmUint32::new(0),
        }),
        unique: TpmuPublicId::Rsa(TpmBuffer::new()),
        ..signing(TpmEccCurve::NistP256)
    }
}

fn primary(hierarchy: u32, public: TpmtPublic) -> TpmCreatePrimaryCommand {
    TpmCreatePrimaryCommand {
        handles: [TpmHandle::new(hierarchy)],
        in_sensitive: TpmsSensitiveCreate::default().into(),
        in_public: public.into(),
        outside_info: TpmBuffer::new(),
        creation_pcr: TpmList::new(),
    }
}

fn child(parent: TpmHandle, public: TpmtPublic) -> TpmCreateCommand {
    let TpmCreatePrimaryCommand { in_sensitive, in_public, outside_info, creation_pcr, .. } = primary(OWNER, public);
    TpmCreateCommand { handles: [parent], in_sensitive, in_public, outside_info, creation_pcr }
}

fn sign(key: TpmHandle, digest: &[u8]) -> TpmSignCommand {
    TpmSignCommand {
        handles: [key],
        digest: buffer(digest).unwrap(),
        in_scheme: TpmtSigScheme { scheme: TpmAlgId::Ecdsa, details: TpmuSigScheme::Hash(SHA256) },
        validation: TpmtTkHashcheck { tag: TpmSt::HashCheck, ..Default::default() },
    }
}

fn verify(public: &TpmtPublic, digest: &[u8], response: TpmSignResponse) {
    let (TpmuPublicId::Ecc(p), TpmuSignature::Ecdsa(s)) = (&public.unique, response.signature.signature) else {
        panic!()
    };
    let key = VerifyingKey::from_sec1_bytes(&[&[4], &*p.x, &*p.y].concat()).unwrap();
    let signature = Signature::from_slice(&[&*s.signature_r, &*s.signature_s].concat()).unwrap();
    key.verify_prehash(digest, &signature).unwrap();
}

/// The key file Fleet writes, and the parent it was made under.
fn enroll(tpm: &Tpm, client: &mut Client) -> (TpmCreatePrimaryResponse, TpmCreateResponse) {
    let parent: TpmCreatePrimaryResponse = run(tpm, client, &primary(OWNER, storage())).unwrap();
    let key = run(tpm, client, &child(parent.handles[0], signing(TpmEccCurve::NistP256))).unwrap();
    (parent, key)
}

fn load(parent: TpmHandle, key: &TpmCreateResponse) -> TpmLoadCommand {
    TpmLoadCommand { handles: [parent], in_private: key.out_private.clone(), in_public: key.out_public.clone() }
}

#[test]
fn fleet_makes_a_key_and_finds_it_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (parent, key) = enroll(&tpm(&dir), &mut Client::default());

    let (tpm, mut client) = (tpm(&dir), Client::default());
    let again: TpmCreatePrimaryResponse = run(&tpm, &mut client, &primary(OWNER, storage())).unwrap();
    assert_eq!(again.name, parent.name);
    let loaded: TpmLoadResponse = run(&tpm, &mut client, &load(again.handles[0], &key)).unwrap();
    assert_eq!(*loaded.name, name(&bytes(&key.out_public.inner).unwrap()));
    let flush = TpmFlushContextCommand { handles: [], flush_handle: again.handles[0] };
    run::<TpmFlushContextResponse>(&tpm, &mut client, &flush).unwrap();
    verify(&key.out_public, &[7; 32], run(&tpm, &mut client, &sign(loaded.handles[0], &[7; 32])).unwrap());

    // Nobody sees another's objects.
    let other = run::<TpmSignResponse>(&tpm, &mut Client::default(), &sign(loaded.handles[0], &[7; 32]));
    assert_eq!(other.unwrap_err(), TpmRcBase::Handle.value());
}

#[test]
fn a_signing_primary_is_its_template() {
    let dir = tempfile::tempdir().unwrap();
    let make =
        |public| run::<TpmCreatePrimaryResponse>(&tpm(&dir), &mut Client::default(), &primary(OWNER, public)).unwrap();
    let (first, again) = (make(signing(TpmEccCurve::NistP256)), make(signing(TpmEccCurve::NistP256)));
    assert_eq!(first.out_public, again.out_public);
    let unique = TpmuPublicId::Ecc(TpmsEccPoint { x: buffer(b"another").unwrap(), y: TpmBuffer::new() });
    assert_ne!(make(TpmtPublic { unique, ..signing(TpmEccCurve::NistP256) }).out_public, first.out_public);
}

#[test]
fn what_it_cannot_do_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (tpm, mut client) = (tpm(&dir), Client::default());
    let mut refused = |c: TpmCreatePrimaryCommand, rc: TpmRcBase| {
        assert_eq!(run::<TpmCreatePrimaryResponse>(&tpm, &mut client, &c).unwrap_err(), rc.value());
    };
    let p256 = || signing(TpmEccCurve::NistP256);
    refused(primary(OWNER, signing(TpmEccCurve::NistP384)), TpmRcBase::Curve); // so Fleet takes P-256
    refused(primary(TpmRh::Endorsement.value(), p256()), TpmRcBase::Hierarchy);
    refused(primary(OWNER, TpmtPublic { auth_policy: buffer(&[1; 32]).unwrap(), ..p256() }), TpmRcBase::Policy);
    let movable = TpmaObject::from_bits_truncate(0x40070);
    refused(primary(OWNER, TpmtPublic { object_attributes: movable, ..p256() }), TpmRcBase::Attributes);
    let mut password = primary(OWNER, p256());
    password.in_sensitive.inner.user_auth = secret(b"pin");
    refused(password, TpmRcBase::Value);

    let command = primary(OWNER, p256());
    for (auth, rc) in [(None, TpmRcBase::AuthMissing), (Some(&b"wrong"[..]), TpmRcBase::BadAuth)] {
        let out = tpm.run(&mut client, &frame(&command, auth));
        assert_eq!(TpmResponse::cast(&out).unwrap().rc().unwrap().value(), rc.value());
    }
}

#[test]
fn only_its_own_keys_are_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let (tpm, mut client) = (tpm(&dir), Client::default());
    let (parent, key) = enroll(&tpm, &mut client);
    let mut refused = |private: &[u8], public: &TpmCreateResponse, rc: TpmRcBase| {
        let command = TpmLoadCommand { in_private: secret(private), ..load(parent.handles[0], public) };
        assert_eq!(run::<TpmLoadResponse>(&tpm, &mut client, &command).unwrap_err(), rc.value());
    };
    let mut changed = key.out_private.to_vec();
    changed[40] ^= 1;
    refused(&changed, &key, TpmRcBase::Integrity);
    refused(&key.out_private[32..], &key, TpmRcBase::Integrity); // a handle of the enclave, bare
    let (_, other) = enroll(&tpm, &mut Client::default());
    refused(&key.out_private, &other, TpmRcBase::Binding);
}

#[test]
fn damaged_commands_get_well_formed_answers() {
    let dir = tempfile::tempdir().unwrap();
    let (tpm, mut client) = (tpm(&dir), Client::default());
    let (parent, key) = enroll(&tpm, &mut client);
    let loaded: TpmLoadResponse = run(&tpm, &mut client, &load(parent.handles[0], &key)).unwrap();
    let cap = TpmGetCapabilityCommand {
        handles: [],
        cap: TpmCap::TpmProperties,
        property: TpmUint32::new(0x105),
        property_count: TpmUint32::new(1),
    };
    let good = [
        frame(&primary(OWNER, storage()), Some(b"")),
        frame(&child(parent.handles[0], signing(TpmEccCurve::NistP256)), Some(b"")),
        frame(&load(parent.handles[0], &key), Some(b"")),
        frame(&sign(loaded.handles[0], &[7; 32]), Some(b"")),
        frame(&cap, None),
    ];
    let mut random = [0; 4];
    for i in 0..200_000 {
        let mut command = good[i % good.len()].clone();
        for _ in 0..1 + i % 3 {
            getrandom::fill(&mut random).unwrap();
            let at = u16::from_be_bytes([random[0], random[1]]) as usize % command.len();
            command[at] = random[2];
        }
        if random[3] < 32 {
            command.truncate(random[3] as usize * 8);
        }
        let out = tpm.run(&mut client, &command);
        assert_eq!(u32::from_be_bytes(out[2..6].try_into().unwrap()) as usize, out.len());
        client.0.retain(|h, _| *h == parent.handles[0].value() || *h == loaded.handles[0].value());
    }
}

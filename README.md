# septpm

Hardware-held keys for Linux on Apple Silicon Macs. These Macs have no TPM, but they have a Secure Enclave, and
[Aurora](https://github.com/aurora-silicon)'s kernel lets Linux use it. septpm puts two standard interfaces in front:

```
Fleet  → /dev/tpmrm0 → septpm ─────────────────┐
                                               ├→ /dev/sep-key → Secure Enclave
Chrome → NSS → libseptpm_pkcs11.so ────────────┘
```

- **septpm**, a service that is a small TPM 2.0: enough for the
  [host identity certificates](https://fleetdm.com/guides/fleetd-authentication) of Fleet's agent.
- **libseptpm_pkcs11.so**, a PKCS#11 module for client certificates (mTLS) in Chrome.

Signing keys are ECDSA P-256. They are made in the enclave and are never handed out.

This is experimental. Tested on one Mac, an M4 Mac mini: the key code of Fleet's agent (not yet the whole agent with a
server), and a login with Chrome 159. A signature takes about 140 ms.

## What it is designed to protect against, and what not

Nobody independent has reviewed this. It relies on the Secure Enclave, Aurora's driver and this code all working as
intended.

- **A key should not be copyable**, even by root. What is on the disk is a handle that only this Mac's enclave can use, under
  this Linux installation. A reinstall is a new identity.
- **Whoever controls the machine can use a key** while they do: root, the group `tss` through the TPM, and the group
  `sep-key` with a handle it can read. There are no PINs, as root could get around them.
- **A server cannot verify any of this.** There is no attestation: a certificate says that a key is in an enclave only
  as far as whoever issued it knows. The TPM names its maker `E7SE` and does not pose as a chip.

## Install

It needs Rust 1.95, `/dev/sep-key` (Aurora's kernel) and, for Chrome, `aurora-sep-sk`, which makes the group `sep-key`.

```bash
cargo build --release --locked
sudo ./install.sh
```

To remove it, `sudo systemctl disable --now septpm` and delete the files that `install.sh` lists. Without
`/var/lib/septpm`, every key made through the TPM is lost.

### Fleet

Build the agent's package with `--fleet-managed-host-identity-certificate`, and have it wait for the TPM:

```ini
# /etc/systemd/system/orbit.service.d/septpm.conf
[Unit]
Wants=septpm.service
After=septpm.service
```

### Chrome

```bash
sudo usermod -aG sep-key $USER                # once; then log in again
septpm-cert work "Your Name" > work.csr       # makes the key, with sudo

# Have work.csr signed; the CA must take ECDSA P-256. Save the certificate (PEM) as:
#   ~/.local/share/septpm/work.crt

db=~/.local/share/pki/nssdb                   # Chrome 146 and later
[ -d ~/.pki/nssdb ] && db=~/.pki/nssdb        # used instead where it exists
mkdir -p $db
[ -f $db/cert9.db ] || certutil -N -d sql:$db --empty-password
modutil -dbdir sql:$db -add septpm -libfile /usr/local/lib/libseptpm_pkcs11.so
```

`certutil` and `modutil` are in `libnss3-tools`. Close Chrome before `modutil`. Chrome asks which certificate to use,
unless the policy `AutoSelectCertificateForUrls` says so.

## The TPM

It knows `CreatePrimary`, `Create`, `Load`, `Sign`, `FlushContext` and the maker's name through `GetCapability`, and
refuses all else: passwords, encrypted sessions, policies, PCRs, sealing, NV storage. So no disk unlock and no measured
boot. If the kernel has a TPM of its own, the service does not start.

- A chip derives its primary keys from a seed. The enclave makes only random ones, so `/var/lib/septpm` keeps a handle
  for each `CreatePrimary` template. Deleting that folder is `tpm2_clear`. It holds at most 64 files; a member of `tss`
  can fill it, and then no new primary can be made.
- Fleet wants an RSA storage key above its own. The enclave wraps keys itself, so nothing is ever decrypted with that
  one: septpm makes it, keeps the public half and drops the private one.
- Key blobs carry a MAC, so that the service, which is root, uses only handles it made.

## Code

| | |
|---|---|
| `crates/sep-key` | the enclave's ioctls, and software keys for tests |
| `crates/septpm` | the TPM: `tpm.rs` the commands, `store.rs` the state folder, `cuse.rs` the device |
| `crates/pkcs11` | the key store under Google's [native-pkcs11](https://github.com/google/native-pkcs11) |
| `crates/septpm-cert` | makes a key and a certificate request |

`cargo test` tests the TPM, and `tests/mtls.sh` a login with `openssl` and NSS. Neither needs a Mac, as they use software
keys, which a normal build leaves out.

## License

Apache-2.0

// SPDX-License-Identifier: Apache-2.0
//! septpm: a small TPM 2.0 at `/dev/tpmrm0` whose signing keys are in the Secure Enclave.

mod cuse;
mod store;
mod tpm;

fn main() -> std::io::Result<()> {
    let state = std::env::var("STATE_DIRECTORY").unwrap_or_else(|_| "/var/lib/septpm".into());
    let device = std::env::args().nth(1).unwrap_or_else(|| "tpmrm0".into()); // another, to try it beside a TPM
    let tpm = tpm::Tpm::new(sep_key::Enclave::open()?, store::Store::open(state)?);
    cuse::serve(tpm, &device, || {
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    })
}

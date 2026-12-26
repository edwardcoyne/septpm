#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Installs what "cargo build --release --locked" built, and (re)starts the service. Run it with sudo.
set -eu
cd "$(dirname "$0")"

install -Dm755 -t /usr/local/bin target/release/septpm target/release/septpm-cert
install -Dm644 -t /usr/local/lib target/release/libseptpm_pkcs11.so
install -Dm644 -t /etc/systemd/system dist/septpm.service
install -Dm644 -t /etc/udev/rules.d dist/70-septpm.rules
install -Dm644 dist/septpm.sysusers /etc/sysusers.d/septpm.conf
install -Dm644 dist/septpm.modules /etc/modules-load.d/septpm.conf

systemd-sysusers septpm.conf
udevadm control --reload
modprobe cuse
systemctl daemon-reload
systemctl enable septpm
systemctl restart septpm

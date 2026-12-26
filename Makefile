.PHONY: build test install uninstall

build:
	cargo build --release --locked

test:
	cargo test --locked
	tests/mtls.sh

# Run "make build" first, as yourself, then "sudo make install".
install:
	install -Dm755 target/release/septpm target/release/septpm-cert -t /usr/local/bin
	install -Dm644 target/release/libseptpm_pkcs11.so -t /usr/local/lib
	install -Dm644 dist/septpm.service -t /etc/systemd/system
	install -Dm644 dist/70-septpm.rules -t /etc/udev/rules.d
	install -Dm644 dist/septpm.sysusers /etc/sysusers.d/septpm.conf
	install -Dm644 dist/septpm.modules /etc/modules-load.d/septpm.conf
	systemd-sysusers septpm.conf
	udevadm control --reload
	modprobe cuse
	systemctl daemon-reload
	systemctl enable septpm
	systemctl restart septpm

# Leaves /var/lib/septpm: without it, every key made through the TPM is lost.
uninstall:
	systemctl disable --now septpm
	rm -f /usr/local/bin/septpm /usr/local/bin/septpm-cert /usr/local/lib/libseptpm_pkcs11.so \
	    /etc/systemd/system/septpm.service /etc/udev/rules.d/70-septpm.rules \
	    /etc/sysusers.d/septpm.conf /etc/modules-load.d/septpm.conf

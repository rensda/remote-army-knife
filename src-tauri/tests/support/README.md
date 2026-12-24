Test-only keys. Never use them anywhere else.

- id_ed25519 / id_ed25519.pub: generated for these tests with ssh-keygen, no passphrase.
- ppk_ed25519_enc.ppk: PuTTY v3 test vector from the ssh-key crate (Apache-2.0 OR MIT, RustCrypto), passphrase '123'.
- host_ed25519: host key of the in-process test server (ssh-keygen, no passphrase).
- pkcs8_scrypt_enc.pem: ed25519, `openssl pkcs8 -topk8 -scrypt -scrypt_N 2 -scrypt_r 1 -scrypt_p 1`, passphrase '123'.
- legacy_rsa_enc.pem: `openssl genrsa -traditional -aes128`, passphrase '123'.

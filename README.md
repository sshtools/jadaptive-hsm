# jadaptive-hsm

## User-scoped platform storage

`PlatformEncryptionProvider` adds operating-system-backed storage without
changing the existing software or hardware builders. Use `currentPlatform()`
to find the candidate backend and `open(backend, namespace, createIfMissing)`
to open it. A candidate is not a guarantee of availability. Open and test the
provider inside the installed application under the intended OS identity.

- macOS uses a generic Keychain item to hold the envelope-wrapping key.
- Windows uses current-user DPAPI to protect each envelope key.
- Linux desktop uses Secret Service through `/usr/bin/secret-tool` and the
  process's D-Bus session. Headless installations can configure an existing
  software, PKCS#11, or KMS provider.

Use a stable, application-specific namespace. Serialize first-time creation
and set `createIfMissing` to false for an existing vault. Verify an encrypted
probe saved at provisioning before opening an existing vault. This detects
a backend, namespace, OS identity, or key change without replacing the vault.

The legacy `linux` backend now fails during initialization because its
in-memory key could not survive restart. Configure `pkcs11` for a
provisioned TPM token.

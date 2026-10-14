# Google Cloud KMS HardwareKeyProvider

This document explains how to configure `jadaptive-hsm` to use Google Cloud KMS as a `HardwareKeyProvider`.

## Overview

The implementation class is:

- `com.jadaptive.hsm.encrypt.hardware.GoogleCloudKmsHardwareKeyProvider`

It wraps and unwraps envelope keys using Google Cloud KMS `Encrypt` and `Decrypt` operations on a symmetric key.

## Prerequisites

1. A Google Cloud project with Cloud KMS enabled.
2. A key ring and a symmetric key (purpose: `ENCRYPT_DECRYPT`).
3. IAM permissions for the runtime principal:
   - `cloudkms.cryptoKeyVersions.useToEncrypt`
   - `cloudkms.cryptoKeyVersions.useToDecrypt`
4. Application Default Credentials (ADC), or a service account JSON key file.

## KMS Key Resource Name

Use the full crypto key resource name:

`projects/<PROJECT_ID>/locations/<LOCATION>/keyRings/<KEY_RING>/cryptoKeys/<KEY_NAME>`

Example:

`projects/acme-prod/locations/europe-west2/keyRings/main-ring/cryptoKeys/hsm-envelope-key`

## Java Configuration

Use the `HardwareEncryptionProvider` builder with the Google Cloud KMS settings.

```java
import com.jadaptive.hsm.encrypt.HardwareEncryptionProvider;

HardwareEncryptionProvider provider = HardwareEncryptionProvider.builder()
    .setGoogleCloudKmsKeyName("projects/acme-prod/locations/europe-west2/keyRings/main-ring/cryptoKeys/hsm-envelope-key")
    // Optional: if omitted, standard ADC lookup is used.
    .setGoogleCloudCredentialsPath("/secure/path/service-account.json")
    .build();

String encrypted = provider.encrypt("secret-value");
String decrypted = provider.decrypt(encrypted);
```

## Authentication Options

### Option 1: Application Default Credentials (recommended)

Set one of:

- `GOOGLE_APPLICATION_CREDENTIALS=/path/to/service-account.json`
- Workload Identity / GCE / GKE default service account

If `setGoogleCloudCredentialsPath(...)` is provided, the implementation sets `GOOGLE_APPLICATION_CREDENTIALS` if it is not already set.

### Option 2: Explicit Credentials Path in Builder

Use:

- `.setGoogleCloudCredentialsPath("/path/to/service-account.json")`

## Optional Backend Alias

You can also select this provider via native backend alias:

- `gcp-kms`
- `google-kms`
- `google-cloud-kms`

When using alias selection, still provide:

- Google Cloud KMS key name via `.setGoogleCloudKmsKeyName(...)`

## Behavior Notes

1. This provider does not create KMS keys. The key must already exist.
2. The `keySize`, `keyLabel`, PKCS#11, and JCA keystore settings are ignored when Google Cloud KMS is selected.
3. The provider reports key id as:
   - `gcp-kms:<full-crypto-key-resource-name>`

## Troubleshooting

### ClassNotFoundException for Google KMS classes

Ensure the dependency is present in your runtime classpath:

- `com.google.cloud:google-cloud-kms`

### Permission denied errors

Grant the runtime identity:

- `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key or key ring.

### Invalid key resource name

Verify the full resource format exactly matches:

`projects/.../locations/.../keyRings/.../cryptoKeys/...`
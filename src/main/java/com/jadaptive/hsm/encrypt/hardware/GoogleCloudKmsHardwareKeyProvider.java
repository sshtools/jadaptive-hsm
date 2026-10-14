package com.jadaptive.hsm.encrypt.hardware;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

/**
 * Hardware key provider backed by Google Cloud KMS symmetric Encrypt/Decrypt.
 *
 * This implementation uses reflection so the core module does not need static
 * JPMS requires clauses for Google libraries.
 */
class GoogleCloudKmsHardwareKeyProvider implements HardwareKeyProvider {

    private static final String KMS_CLIENT = "com.google.cloud.kms.v1.KeyManagementServiceClient";
    private static final String CRYPTO_KEY_NAME = "com.google.cloud.kms.v1.CryptoKeyName";
    private static final String ENCRYPT_REQUEST = "com.google.cloud.kms.v1.EncryptRequest";
    private static final String DECRYPT_REQUEST = "com.google.cloud.kms.v1.DecryptRequest";
    private static final String BYTE_STRING = "com.google.protobuf.ByteString";

    private final String keyResourceName;
    private final String credentialsPath;

    private Object kmsClient;
    private Object kmsKeyName;

    GoogleCloudKmsHardwareKeyProvider(String keyResourceName, String credentialsPath) {
        this.keyResourceName = keyResourceName == null ? "" : keyResourceName.trim();
        this.credentialsPath = credentialsPath == null ? "" : credentialsPath.trim();
    }

    @Override
    public void init() throws Exception {
        if (keyResourceName.isBlank()) {
            throw new IllegalArgumentException("Google Cloud KMS key resource name is required.");
        }

        if (!credentialsPath.isBlank() && System.getProperty("GOOGLE_APPLICATION_CREDENTIALS") == null) {
            System.setProperty("GOOGLE_APPLICATION_CREDENTIALS", credentialsPath);
        }

        Class<?> clientClass = Class.forName(KMS_CLIENT);
        Method create = clientClass.getMethod("create");
        kmsClient = create.invoke(null);

        Class<?> keyNameClass = Class.forName(CRYPTO_KEY_NAME);
        Method parse = keyNameClass.getMethod("parse", String.class);
        kmsKeyName = parse.invoke(null, keyResourceName);
    }

    @Override
    public byte[] encrypt(byte[] data) throws Exception {
        ensureInitialized();

        Object plaintext = toByteString(data);

        Class<?> requestClass = Class.forName(ENCRYPT_REQUEST);
        Object builder = requestClass.getMethod("newBuilder").invoke(null);
        invoke(builder, "setName", String.class, kmsKeyName.toString());
        invoke(builder, "setPlaintext", Class.forName(BYTE_STRING), plaintext);
        Object request = invoke(builder, "build");

        Object response = invoke(kmsClient, "encrypt", requestClass, request);
        Object ciphertext = invoke(response, "getCiphertext");
        return byteStringToByteArray(ciphertext);
    }

    @Override
    public byte[] decrypt(byte[] data) throws Exception {
        ensureInitialized();

        Object ciphertext = toByteString(data);

        Class<?> requestClass = Class.forName(DECRYPT_REQUEST);
        Object builder = requestClass.getMethod("newBuilder").invoke(null);
        invoke(builder, "setName", String.class, kmsKeyName.toString());
        invoke(builder, "setCiphertext", Class.forName(BYTE_STRING), ciphertext);
        Object request = invoke(builder, "build");

        Object response = invoke(kmsClient, "decrypt", requestClass, request);
        Object plaintext = invoke(response, "getPlaintext");
        return byteStringToByteArray(plaintext);
    }

    @Override
    public boolean isAvailable() {
        try {
            Class.forName(KMS_CLIENT);
            Class.forName(CRYPTO_KEY_NAME);
            Class.forName(ENCRYPT_REQUEST);
            Class.forName(DECRYPT_REQUEST);
            Class.forName(BYTE_STRING);
            return true;
        } catch (ClassNotFoundException ex) {
            return false;
        }
    }

    @Override
    public String getKeyId() {
        return "gcp-kms:" + keyResourceName;
    }

    private void ensureInitialized() {
        if (kmsClient == null || kmsKeyName == null) {
            throw new IllegalStateException("Google Cloud KMS provider not initialized.");
        }
    }

    private Object toByteString(byte[] data) throws Exception {
        Class<?> byteStringClass = Class.forName(BYTE_STRING);
        Method copyFrom = byteStringClass.getMethod("copyFrom", byte[].class);
        return copyFrom.invoke(null, data);
    }

    private byte[] byteStringToByteArray(Object byteString) throws Exception {
        Method toByteArray = byteString.getClass().getMethod("toByteArray");
        return (byte[]) toByteArray.invoke(byteString);
    }

    private Object invoke(Object target, String methodName, Class<?> argType, Object arg) throws Exception {
        Method m = target.getClass().getMethod(methodName, argType);
        return m.invoke(target, arg);
    }

    private Object invoke(Object target, String methodName) throws Exception {
        Method m = target.getClass().getMethod(methodName);
        return m.invoke(target);
    }
}
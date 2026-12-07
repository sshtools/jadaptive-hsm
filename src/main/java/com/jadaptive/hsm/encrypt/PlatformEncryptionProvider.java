package com.jadaptive.hsm.encrypt;

import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.WinCrypt;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Protects envelope keys with the current user's operating system facilities. */
public final class PlatformEncryptionProvider extends BaseEnvelopeEncryptionProvider {
    public enum Backend { MAC_KEYCHAIN, WINDOWS_DPAPI, LINUX_SECRET_SERVICE }

    private final Backend backend;
    private final SecretKeySpec master;
    private final byte[] context;

    private PlatformEncryptionProvider(Backend backend, String namespace, byte[] key) {
        this.backend = backend;
        this.context = namespace.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        this.master = key == null ? null : new SecretKeySpec(key, "AES");
    }

    public static Optional<Backend> currentPlatform() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.startsWith("mac")) return Optional.of(Backend.MAC_KEYCHAIN);
        if (os.startsWith("windows")) return Optional.of(Backend.WINDOWS_DPAPI);
        if (os.startsWith("linux")) return Optional.of(Backend.LINUX_SECRET_SERVICE);
        return Optional.empty();
    }

    /**
     * Opens the named application key. The application must serialize first-time
     * creation for a namespace and use createIfMissing only for a new vault.
     * A caller should keep a persisted encrypted probe to check key continuity.
     */
    public static PlatformEncryptionProvider open(Backend backend, String namespace, boolean createIfMissing)
            throws IOException {
        if (currentPlatform().orElse(null) != backend || namespace == null
                || !namespace.matches("[A-Za-z0-9._-]{1,180}")) {
            throw new IOException("Unsupported platform credential store or key namespace");
        }
        if (backend == Backend.WINDOWS_DPAPI) return new PlatformEncryptionProvider(backend, namespace, null);
        byte[] key = null;
        try {
            key = load(backend, namespace);
            if (key == null && createIfMissing) {
                byte[] generated = new byte[32];
                new SecureRandom().nextBytes(generated);
                try {
                    if (backend == Backend.MAC_KEYCHAIN) MacKeychain.add(namespace, generated);
                    else secretService(namespace, generated);
                    key = load(backend, namespace);
                } finally {
                    Arrays.fill(generated, (byte) 0);
                }
            }
            if (key == null || key.length != 32) throw new IOException("Platform vault key unavailable");
            return new PlatformEncryptionProvider(backend, namespace, key);
        } catch (IllegalArgumentException | LinkageError failure) {
            throw new IOException("Platform credential store unavailable", failure);
        } finally {
            if (key != null) Arrays.fill(key, (byte) 0);
        }
    }

    private static byte[] load(Backend backend, String namespace) throws IOException {
        return backend == Backend.MAC_KEYCHAIN ? MacKeychain.find(namespace) : secretService(namespace, null);
    }

    private static byte[] secretService(String namespace, byte[] secret) throws IOException {
        Path tool = Path.of("/usr/bin/secret-tool");
        if (!Files.isExecutable(tool) || System.getenv("DBUS_SESSION_BUS_ADDRESS") == null) {
            throw new IOException("Secret Service session unavailable");
        }
        var command = secret == null
                ? new ProcessBuilder(tool.toString(), "lookup", "application", "jadaptive-hsm", "vault", namespace)
                : new ProcessBuilder(tool.toString(), "store", "--label=Jadaptive vault key",
                        "application", "jadaptive-hsm", "vault", namespace);
        var process = command.redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            try (var input = process.getOutputStream()) {
                if (secret != null) {
                    byte[] encoded = Base64.getEncoder().encode(secret);
                    try { input.write(encoded); } finally { Arrays.fill(encoded, (byte) 0); }
                }
            }
            if (!process.waitFor(4, TimeUnit.SECONDS)) throw new IOException("Secret Service did not respond");
            if (secret == null && process.exitValue() == 1) return null;
            if (process.exitValue() != 0) throw new IOException("Secret Service request failed");
            if (secret != null) return null;
            byte[] encoded = process.getInputStream().readNBytes(128);
            try {
                int length = encoded.length;
                if (length > 0 && encoded[length - 1] == '\n') length--;
                if (length != 44) throw new IOException("Invalid Secret Service key");
                byte[] value = Arrays.copyOf(encoded, length);
                try { return Base64.getDecoder().decode(value); } finally { Arrays.fill(value, (byte) 0); }
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new IOException("Secret Service request interrupted", failure);
        } finally {
            process.destroyForcibly();
        }
    }

    @Override
    public int priority() {
        return 10;
    }

    @Override
    protected byte[] encryptKey(byte[] key) throws Exception {
        if (backend == Backend.WINDOWS_DPAPI) return Crypt32Util.cryptProtectData(key, context, WinCrypt.CRYPTPROTECT_UI_FORBIDDEN, null, null);
        return transform(Cipher.ENCRYPT_MODE, key);
    }

    @Override
    protected byte[] decryptKey(byte[] wrappedKey) throws Exception {
        if (backend == Backend.WINDOWS_DPAPI) return Crypt32Util.cryptUnprotectData(wrappedKey, context, WinCrypt.CRYPTPROTECT_UI_FORBIDDEN, null);
        return transform(Cipher.DECRYPT_MODE, wrappedKey);
    }

    private byte[] transform(int mode, byte[] value) throws Exception {
        Cipher cipher = Cipher.getInstance("AESWrap");
        cipher.init(mode, master);
        return cipher.doFinal(value);
    }
}

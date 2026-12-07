package com.jadaptive.hsm.encrypt;

import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.io.IOException;

final class MacKeychain {
    private static final int UTF8 = 0x08000100;
    private static final int ITEM_NOT_FOUND = -25300;
    private static final int DUPLICATE_ITEM = -25299;
    private static final NativeLibrary SECURITY = NativeLibrary.getInstance("/System/Library/Frameworks/Security.framework/Security");
    private static final NativeLibrary CORE = NativeLibrary.getInstance("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");

    private MacKeychain() {
    }

    static byte[] find(String namespace) throws IOException {
        try (var item = new Query(namespace)) {
            item.set("kSecReturnData", coreConstant("kCFBooleanTrue"));
            item.set("kSecMatchLimit", securityConstant("kSecMatchLimitOne"));
            var value = new PointerByReference();
            int status = SECURITY.getFunction("SecItemCopyMatching").invokeInt(new Object[]{item.dictionary, value});
            if (status == ITEM_NOT_FOUND) return null;
            check(status);
            Pointer data = value.getValue();
            try {
                long length = CORE.getFunction("CFDataGetLength").invokeLong(new Object[]{data});
                if (length != 32) throw new IOException("Invalid Keychain key");
                Pointer bytes = CORE.getFunction("CFDataGetBytePtr").invokePointer(new Object[]{data});
                return bytes.getByteArray(0, (int) length);
            } finally {
                release(data);
            }
        }
    }

    static void add(String namespace, byte[] secret) throws IOException {
        try (var item = new Query(namespace)) {
            Pointer data = CORE.getFunction("CFDataCreate").invokePointer(new Object[]{null, secret, (long) secret.length});
            if (data == null) throw new IOException("Could not create Keychain key data");
            try {
                item.set("kSecValueData", data);
                int status = SECURITY.getFunction("SecItemAdd").invokeInt(new Object[]{item.dictionary, null});
                if (status != DUPLICATE_ITEM) check(status);
            } finally {
                release(data);
            }
        }
    }

    private static void check(int status) throws IOException {
        if (status != 0) throw new IOException("Keychain request failed (status " + status + ")");
    }

    private static Pointer securityConstant(String name) {
        return SECURITY.getGlobalVariableAddress(name).getPointer(0);
    }

    private static Pointer coreConstant(String name) {
        return CORE.getGlobalVariableAddress(name).getPointer(0);
    }

    private static void release(Pointer value) {
        if (value != null) CORE.getFunction("CFRelease").invokeVoid(new Object[]{value});
    }

    private static final class Query implements AutoCloseable {
        final Pointer dictionary = CORE.getFunction("CFDictionaryCreateMutable").invokePointer(new Object[]{
            null, 0L, CORE.getGlobalVariableAddress("kCFTypeDictionaryKeyCallBacks"),
            CORE.getGlobalVariableAddress("kCFTypeDictionaryValueCallBacks")
        });

        Query(String namespace) throws IOException {
            if (dictionary == null) throw new IOException("Could not create a Keychain query");
            try {
                set("kSecClass", securityConstant("kSecClassGenericPassword"));
                text("kSecAttrService", "com.jadaptive.hsm");
                text("kSecAttrAccount", namespace);
                set("kSecUseAuthenticationUI", securityConstant("kSecUseAuthenticationUIFail"));
            } catch (IOException | RuntimeException failure) {
                close();
                throw failure;
            }
        }

        void text(String key, String value) throws IOException {
            Pointer string = CORE.getFunction("CFStringCreateWithCString").invokePointer(new Object[]{null, value, UTF8});
            if (string == null) throw new IOException("Could not encode Keychain attributes");
            try { set(key, string); } finally { release(string); }
        }

        void set(String key, Pointer value) {
            CORE.getFunction("CFDictionarySetValue").invokeVoid(new Object[]{dictionary, securityConstant(key), value});
        }

        @Override
        public void close() {
            release(dictionary);
        }
    }
}

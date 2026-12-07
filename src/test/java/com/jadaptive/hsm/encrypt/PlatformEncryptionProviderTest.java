package com.jadaptive.hsm.encrypt;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

class PlatformEncryptionProviderTest {
    @Test
    void rejectsInvalidNamespacesBeforeAccessingTheStore() {
        var backend = PlatformEncryptionProvider.currentPlatform().orElse(PlatformEncryptionProvider.Backend.MAC_KEYCHAIN);
        assertThrows(IOException.class, () -> PlatformEncryptionProvider.open(backend, "../invalid", true));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void dpapiReopensWithinTheSameNamespaceAndRejectsAMismatchedNamespace() throws Exception {
        var backend = PlatformEncryptionProvider.Backend.WINDOWS_DPAPI;
        String encrypted = PlatformEncryptionProvider.open(backend, "fixture.first", true).encrypt("test credential");
        assertEquals("test credential", PlatformEncryptionProvider.open(backend, "fixture.first", false).decrypt(encrypted));
        assertThrows(Exception.class,
                () -> PlatformEncryptionProvider.open(backend, "fixture.second", false).decrypt(encrypted));
    }
}

package com.jadaptive.hsm.encrypt.hardware;

class LinuxTpmPkcs11KeyProvider extends AbstractJnaHardwareKeyProvider {

	public LinuxTpmPkcs11KeyProvider(int keySize, String keyLabel) {
		super(keySize, keyLabel);
	}

    @Override
    public void init() {
        throw new UnsupportedOperationException("The legacy Linux backend has no persistent key. Configure PKCS#11 for TPM use.");
    }

	@Override
	protected String[] getLibraryNames() {
		return new String[] { "tpm2-pkcs11", "libtpm2_pkcs11.so", "libtpm2-pkcs11.so", "libtpm2-pkcs11.so.1" };
	}

	@Override
	protected String getProviderName() {
		return "linux-tpm2-pkcs11";
	}
}

package com.jadaptive.hsm.encrypt;

public interface HsmEncryptionProvider {

	int priority();

	String encrypt(String value) throws Exception;

	String decrypt(String value) throws Exception;
}

package com.jadaptive.hsm.encrypt;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.X509Certificate;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import com.jadaptive.hsm.crypto.SelfSignedCertificateGenerator;
public final class SoftwareEncryptionProvider extends BaseEnvelopeEncryptionProvider {
	private final Path keystorePath;
	private final String keystoreAlias;
	private final String keystorePassword;
	private final int keySize;
	private final KeyPair keyPair;

	public SoftwareEncryptionProvider() {
		this(new Builder());
	}

	private SoftwareEncryptionProvider(Builder builder) {
		this.keystorePath = builder.keystorePath;
		this.keystoreAlias = builder.keystoreAlias;
		this.keystorePassword = builder.keystorePassword;
		this.keySize = builder.keySize;
		

		String alias = keystoreAlias;
		char[] password = keystorePassword.toCharArray();

		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
			Security.addProvider(new BouncyCastleProvider());
		}

		try {
			KeyStore keystore = KeyStore.getInstance("PKCS12");
			if (Files.exists(keystorePath)) {
				try (InputStream input = Files.newInputStream(keystorePath)) {
					keystore.load(input, password);
				}
			} else {
				Files.createDirectories(keystorePath.getParent());
				KeyPair generated = SelfSignedCertificateGenerator.generateRsaKeyPair(keySize);
				X509Certificate cert = SelfSignedCertificateGenerator.generateSelfSignedCertificate(
						generated,
						"Jadaptive Software Encryption",
						"SHA256withRSA");
				keystore = SelfSignedCertificateGenerator.createPkcs12Keystore(generated, new X509Certificate[] { cert }, alias,
						password);
				try (OutputStream output = Files.newOutputStream(keystorePath)) {
					keystore.store(output, password);
				}
			}
	
			Key key = keystore.getKey(alias, password);
			if (key == null) {
				throw new IllegalStateException("Software encryption key missing from keystore.");
			}
	
			X509Certificate certificate = (X509Certificate) keystore.getCertificate(alias);
			if (certificate == null) {
				throw new IllegalStateException("Software encryption certificate missing from keystore.");
			}
	
			keyPair = new KeyPair(certificate.getPublicKey(), (java.security.PrivateKey) key);
		}
		catch(IllegalStateException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IllegalStateException("Failed to initialize software encryption provider.", e);
		}
	}

	public static Builder builder() {
		return new Builder();
	}

	@Override
	public int priority() {
		return 100;
	}

	@Override
	protected byte[] encryptKey(byte[] key) throws Exception {
		var cipher = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keyPair.getPublic());
		return cipher.doFinal(key);
	}

	@Override
	protected byte[] decryptKey(byte[] wrappedKey) throws Exception {
		var cipher = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(javax.crypto.Cipher.DECRYPT_MODE, keyPair.getPrivate());
		return cipher.doFinal(wrappedKey);
	}

	public final static class Builder {
		private final static Path DEFAULT_KEYSTORE_PATH = Paths.get("conf").resolve("private").resolve("software-encryption.p12");
		private Path keystorePath = DEFAULT_KEYSTORE_PATH;
		private String keystoreAlias = "software-encryption";
		private String keystorePassword = "changeit";
		private int keySize = 2048;

		public Builder setKeystore(String keystoreFilename) {
			return setKeystore(keystoreFilename == null ? null : Paths.get(keystoreFilename));
		}

		public Builder setKeystore(Path keystorePath) {
			this.keystorePath = keystorePath == null ? DEFAULT_KEYSTORE_PATH : keystorePath;
			return this;
		}

		public Builder setKeystoreAlias(String keystoreAlias) {
			this.keystoreAlias = keystoreAlias == null ? "" : keystoreAlias;
			return this;
		}

		public Builder setKeystorePassword(String keystorePassword) {
			this.keystorePassword = keystorePassword == null ? "" : keystorePassword;
			return this;
		}

		public Builder setKeySize(int keySize) {
			this.keySize = keySize;
			return this;
		}

		public SoftwareEncryptionProvider build() {
			return new SoftwareEncryptionProvider(this);
		}
	}
}

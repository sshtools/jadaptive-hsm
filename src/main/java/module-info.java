open module com.jadaptive.hsm {
    exports com.jadaptive.hsm.crypto;
    exports com.jadaptive.hsm.encrypt;
	requires org.bouncycastle.lts.prov;
	requires org.bouncycastle.lts.pkix;
	requires com.sun.jna;
	requires java.logging;
	requires com.sun.jna.platform;
	requires org.apache.commons.lang3;
}
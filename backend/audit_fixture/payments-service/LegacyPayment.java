import java.security.*;
import javax.crypto.*;
import javax.net.ssl.*;

public class LegacyPayment {
    // Cipher choice hidden in a constant, used far from where it is declared
    private static final String ALGO = "RC4";

    byte[] checksum(byte[] d) throws Exception {
        return MessageDigest.getInstance("MD5").digest(d);
    }
    Cipher card() throws Exception {
        return Cipher.getInstance("DES/ECB/PKCS5Padding");
    }
    KeyPair signingKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        return g.generateKeyPair();
    }
    SSLContext tls() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }
    Cipher stream() throws Exception { return Cipher.getInstance(ALGO); }
}

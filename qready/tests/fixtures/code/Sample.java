import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

class Sample {
    void run(byte[] key) throws Exception {
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher gcm = javax.crypto.Cipher.getInstance("AES_256/GCM/NoPadding");
        Signature sig = Signature.getInstance("SHA256withRSA");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1"));
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        SecretKeySpec spec = new SecretKeySpec(key, "DESede");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
    }
}

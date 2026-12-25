package com.apkencryptor.security;

import android.content.Context;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Date;
import java.util.Enumeration;

/**
 * Manages local PKCS12 signing keystores for APK signing.
 * Uses platform-native RSA KeyFactory so PrivateKey is always compatible with
 * Android Conscrypt/OpenSSL and Google apksig on Android 7.0-16.
 */
public class KeystoreHelper {
    private static final Provider BC_PROVIDER = new BouncyCastleProvider();

    public static class SigningIdentity {
        public final PrivateKey privateKey;
        public final X509Certificate certificate;
        public final String alias;
        public final String sourceDescription;

        public SigningIdentity(PrivateKey privateKey, X509Certificate certificate,
                               String alias, String sourceDescription) {
            this.privateKey = privateKey;
            this.certificate = certificate;
            this.alias = alias;
            this.sourceDescription = sourceDescription;
        }
    }

    private static final String DEFAULT_ALIAS = "apkencryptor_local";
    private static final char[] DEFAULT_PASS = "LocalDevOnly!2026".toCharArray();

    public static File getDefaultKeystoreFile(Context context) {
        File dir = new File(context.getFilesDir(), "keystores");
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return new File(dir, "local_signing.p12");
    }

    public static SigningIdentity loadOrCreateDefault(Context context) throws Exception {
        File ksFile = getDefaultKeystoreFile(context);
        if (ksFile.exists()) {
            try {
                return loadFromFile(ksFile, DEFAULT_PASS, DEFAULT_ALIAS, DEFAULT_PASS, "Local Auto-Generated PKCS12");
            } catch (Exception ignored) {
                // Regenerate if corrupted
            }
        }
        return createAndSavePkcs12(ksFile, DEFAULT_ALIAS, DEFAULT_PASS);
    }

    public static SigningIdentity createAndSavePkcs12(File outFile, String alias, char[] password) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 60_000L);
        Date notAfter = new Date(now + 3650L * 24L * 60L * 60L * 1000L);
        X500Name dn = new X500Name("CN=APK Encryptor Local, O=APKEncryptor, C=ID");
        BigInteger serial = new BigInteger(64, new SecureRandom());

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                dn, serial, notBefore, notAfter, dn, kp.getPublic()
        );
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BC_PROVIDER)
                .build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider(BC_PROVIDER)
                .getCertificate(certBuilder.build(signer));

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(alias, kp.getPrivate(), password, new Certificate[]{cert});

        File parent = outFile.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        try (FileOutputStream fos = new FileOutputStream(outFile)) {
            ks.store(fos, password);
        }

        PrivateKey platformKey = normalizePlatformPrivateKey(kp.getPrivate());
        return new SigningIdentity(platformKey, cert, alias, "Local Auto-Generated PKCS12");
    }

    public static SigningIdentity loadFromFile(File file, char[] storePass, String alias,
                                             char[] keyPass, String label) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(file)) {
            ks.load(fis, storePass);
        }
        String resolvedAlias = alias;
        if (resolvedAlias == null || resolvedAlias.isEmpty() || !ks.containsAlias(resolvedAlias)) {
            Enumeration<String> aliases = ks.aliases();
            if (aliases.hasMoreElements()) {
                resolvedAlias = aliases.nextElement();
            }
        }
        PrivateKey pk = (PrivateKey) ks.getKey(resolvedAlias, keyPass);
        X509Certificate cert = (X509Certificate) ks.getCertificate(resolvedAlias);
        if (pk == null || cert == null) {
            throw new IllegalStateException("Keystore does not contain valid private key/certificate");
        }
        return new SigningIdentity(normalizePlatformPrivateKey(pk), cert, resolvedAlias, label);
    }

    private static PrivateKey normalizePlatformPrivateKey(PrivateKey key) {
        try {
            byte[] encoded = key.getEncoded();
            if (encoded == null) return key;
            String alg = key.getAlgorithm() != null ? key.getAlgorithm() : "RSA";
            return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } catch (Exception e) {
            return key;
        }
    }
}

package com.apkencryptor.engine;

import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import com.apkencryptor.security.KeystoreHelper;
import java.io.File;
import java.util.Collections;

/**
 * SigningEngine signs the repackaged APK with v1 + v2 + v3 schemes using Google apksig
 * and verifies the resulting APK signature.
 */
public class SigningEngine {

    public static class SigningResult {
        public final boolean verified;
        public final String schemeSummary;
        public final String signerDescription;

        public SigningResult(boolean verified, String schemeSummary, String signerDescription) {
            this.verified = verified;
            this.schemeSummary = schemeSummary;
            this.signerDescription = signerDescription;
        }
    }

    public SigningResult signAndVerify(File unsignedApk, File signedApk,
                                       KeystoreHelper.SigningIdentity identity,
                                       int minSdk) throws Exception {
        ApkSigner.SignerConfig signerConfig = new ApkSigner.SignerConfig.Builder(
                identity.alias,
                identity.privateKey,
                Collections.singletonList(identity.certificate)
        ).build();

        ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(signerConfig))
                .setInputApk(unsignedApk)
                .setOutputApk(signedApk)
                .setMinSdkVersion(Math.max(21, minSdk))
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .build();
        signer.sign();

        ApkVerifier verifier = new ApkVerifier.Builder(signedApk)
                .setMinCheckedPlatformVersion(Math.max(21, minSdk))
                .build();
        ApkVerifier.Result result = verifier.verify();
        String schemes = (result.isVerifiedUsingV1Scheme() ? "v1+" : "")
                + (result.isVerifiedUsingV2Scheme() ? "v2+" : "")
                + (result.isVerifiedUsingV3Scheme() ? "v3" : "");
        if (schemes.endsWith("+")) schemes = schemes.substring(0, schemes.length() - 1);

        String errDetail = result.getErrors().isEmpty() ? "" : " (" + result.getErrors().get(0) + ")";
        return new SigningResult(
                result.isVerified(),
                result.isVerified() ? "Verified (" + schemes + ")" : "Verification Failed" + errDetail,
                identity.sourceDescription
        );
    }
}

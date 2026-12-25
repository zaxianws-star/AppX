package com.apkencryptor.engine;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import com.android.apksig.ApkVerifier;
import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.utils.HashUtils;
import java.io.File;
import java.io.InputStream;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.zip.Adler32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Real APK analyzer using ZipFile, DEX header validation, ELF header inspection,
 * Android PackageManager archive parsing, and Google apksig ApkVerifier.
 */
public class ApkAnalyzer {

    public ApkInfo analyze(Context context, File apkFile, String displayFileName) throws Exception {
        if (apkFile == null || !apkFile.exists()) {
            throw new IllegalArgumentException("APK file does not exist");
        }

        ApkInfo info = new ApkInfo();
        info.fileName = (displayFileName != null && !displayFileName.isEmpty()) ? displayFileName : apkFile.getName();
        info.filePath = apkFile.getAbsolutePath();
        info.apkSizeBytes = apkFile.length();

        Set<String> abiSet = new LinkedHashSet<>();

        try (ZipFile zip = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();

                if ("AndroidManifest.xml".equals(name)) {
                    info.hasManifest = true;
                } else if ("resources.arsc".equals(name)) {
                    info.hasResourcesArsc = true;
                } else if (name.startsWith("res/")) {
                    info.resourceFileCount++;
                } else if (name.matches("classes\\d*\\.dex")) {
                    try (InputStream is = zip.getInputStream(entry)) {
                        byte[] data = HashUtils.readAllBytes(is);
                        ApkInfo.DexEntryInfo dex = parseDexEntry(name, data);
                        info.dexFiles.add(dex);
                        info.totalDexSizeBytes += data.length;
                    }
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    String[] parts = name.split("/");
                    String abi = parts.length >= 3 ? parts[1] : "unknown";
                    String libName = parts.length >= 3 ? parts[parts.length - 1] : name;
                    abiSet.add(abi);
                    try (InputStream is = zip.getInputStream(entry)) {
                        byte[] data = HashUtils.readAllBytes(is);
                        ApkInfo.NativeLibInfo lib = parseNativeLib(name, abi, libName, data);
                        info.nativeLibs.add(lib);
                        info.totalNativeSizeBytes += data.length;
                    }
                }
            }
        }

        info.abis.addAll(abiSet);

        if (context != null) {
            populateAndroidArchiveMetadata(context, apkFile, info);
        }
        verifyApkSignatures(apkFile, info);

        return info;
    }

    private void populateAndroidArchiveMetadata(Context context, File apkFile, ApkInfo info) {
        try {
            PackageManager pm = context.getPackageManager();
            int flags = PackageManager.GET_ACTIVITIES | PackageManager.GET_SIGNATURES;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                flags = PackageManager.GET_SIGNING_CERTIFICATES;
            }
            PackageInfo pkgInfo = pm.getPackageArchiveInfo(apkFile.getAbsolutePath(), flags);
            if (pkgInfo != null) {
                info.packageName = pkgInfo.packageName != null ? pkgInfo.packageName : "";
                info.versionName = pkgInfo.versionName != null ? pkgInfo.versionName : "";
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    info.versionCode = pkgInfo.getLongVersionCode();
                } else {
                    @SuppressWarnings("deprecation")
                    long vc = pkgInfo.versionCode;
                    info.versionCode = vc;
                }
                if (pkgInfo.applicationInfo != null) {
                    ApplicationInfo ai = pkgInfo.applicationInfo;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                        info.minSdk = ai.minSdkVersion;
                    }
                    info.targetSdk = ai.targetSdkVersion;
                    info.debuggableFlag = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
                    info.allowBackupFlag = (ai.flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        info.usesCleartextTraffic = (ai.flags & ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void verifyApkSignatures(File apkFile, ApkInfo info) {
        try {
            ApkVerifier verifier = new ApkVerifier.Builder(apkFile).build();
            ApkVerifier.Result result = verifier.verify();
            info.v1Signed = result.isVerifiedUsingV1Scheme();
            info.v2Signed = result.isVerifiedUsingV2Scheme();
            info.v3Signed = result.isVerifiedUsingV3Scheme();
            if (result.isVerified()) {
                info.signatureStatus = buildSchemeLabel(info);
                if (!result.getSignerCertificates().isEmpty()) {
                    X509Certificate cert = result.getSignerCertificates().get(0);
                    info.certSha256 = HashUtils.sha256Hex(cert.getEncoded());
                }
            } else {
                info.signatureStatus = "Unsigned / Invalid";
            }
        } catch (Throwable t) {
            info.signatureStatus = "Not Signed";
        }
    }

    private String buildSchemeLabel(ApkInfo info) {
        StringBuilder sb = new StringBuilder("Verified (");
        boolean first = true;
        if (info.v1Signed) { sb.append("v1"); first = false; }
        if (info.v2Signed) { if (!first) sb.append("+"); sb.append("v2"); first = false; }
        if (info.v3Signed) { if (!first) sb.append("+"); sb.append("v3"); }
        sb.append(")");
        return sb.toString();
    }

    public static ApkInfo.DexEntryInfo parseDexEntry(String name, byte[] data) {
        ApkInfo.DexEntryInfo dex = new ApkInfo.DexEntryInfo();
        dex.name = name;
        dex.sizeBytes = data.length;
        dex.sha256 = HashUtils.sha256Hex(data);

        if (data.length >= 40
                && data[0] == 'd' && data[1] == 'e' && data[2] == 'x' && data[3] == '\n'
                && data[7] == 0) {
            dex.version = new String(data, 4, 3);
            long storedChecksum = ((data[8] & 0xFFL))
                    | ((data[9] & 0xFFL) << 8)
                    | ((data[10] & 0xFFL) << 16)
                    | ((data[11] & 0xFFL) << 24);
            Adler32 adler = new Adler32();
            adler.update(data, 12, data.length - 12);
            dex.headerValid = (storedChecksum == adler.getValue());
        } else {
            dex.version = "Invalid";
            dex.headerValid = false;
        }
        return dex;
    }

    public static ApkInfo.NativeLibInfo parseNativeLib(String path, String abi, String name, byte[] data) {
        ApkInfo.NativeLibInfo lib = new ApkInfo.NativeLibInfo();
        lib.path = path;
        lib.abi = abi;
        lib.name = name;
        lib.sizeBytes = data.length;
        lib.sha256 = HashUtils.sha256Hex(data);
        lib.elfValid = data.length >= 16
                && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F';
        String asciiProbe = new String(data, 0, Math.min(data.length, 65536));
        lib.hasDebugSymbols = asciiProbe.contains(".debug_info") || asciiProbe.contains(".debug_line");
        return lib;
    }
}

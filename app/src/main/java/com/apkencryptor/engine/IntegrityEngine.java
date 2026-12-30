package com.apkencryptor.engine;

import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.model.ProtectionConfig;
import com.apkencryptor.utils.HashUtils;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * IntegrityEngine builds a unified integrity manifest (assets/apk_protection_manifest.json)
 * and repackages the APK with proper zipalign boundaries:
 * - 4096-byte page alignment for uncompressed .so native libraries
 * - 4-byte alignment for resources.arsc and other STORED entries
 * Required by Android 11+ (API 30+) PackageInstaller.
 */
public class IntegrityEngine {

    private static class CountingOutputStream extends FilterOutputStream {
        long count = 0;

        CountingOutputStream(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            count += len;
        }
    }

    public JSONObject buildProtectionManifest(ApkInfo info, ProtectionConfig cfg) throws Exception {
        JSONObject root = new JSONObject();
        root.put("tool", "APKEncryptor");
        root.put("version", "1.0.0");
        root.put("generatedAt", System.currentTimeMillis());
        root.put("packageName", info.packageName);
        root.put("versionName", info.versionName);
        root.put("versionCode", info.versionCode);

        JSONObject protections = new JSONObject();
        protections.put("dexProtection", cfg.dexProtection);
        protections.put("nativeProtection", cfg.nativeProtection);
        protections.put("resourceProtection", cfg.resourceProtection);
        protections.put("stringObfuscation", cfg.stringObfuscation);
        protections.put("codeObfuscation", cfg.codeObfuscation);
        protections.put("apkIntegrityCheck", cfg.apkIntegrityCheck);
        protections.put("manifestHardening", cfg.manifestHardening);
        protections.put("debugDetection", cfg.debugDetection);
        protections.put("releaseSigning", cfg.releaseSigning);
        root.put("protections", protections);

        // Unified DEX summary (single consolidated entry instead of 65+ verbose blocks)
        boolean allDexValid = !info.dexFiles.isEmpty();
        MessageDigest combinedMd = MessageDigest.getInstance("SHA-256");
        for (ApkInfo.DexEntryInfo d : info.dexFiles) {
            if (!d.headerValid) allDexValid = false;
            if (d.sha256 != null) {
                combinedMd.update(d.sha256.getBytes(StandardCharsets.UTF_8));
            }
        }
        JSONObject dexSummary = new JSONObject();
        dexSummary.put("count", info.dexFiles.size());
        dexSummary.put("totalBytes", info.totalDexSizeBytes);
        dexSummary.put("allHeadersValid", allDexValid);
        dexSummary.put("combinedSha256", toHex(combinedMd.digest()));
        root.put("dexSummary", dexSummary);

        JSONArray libArr = new JSONArray();
        for (ApkInfo.NativeLibInfo l : info.nativeLibs) {
            JSONObject obj = new JSONObject();
            obj.put("path", l.path);
            obj.put("abi", l.abi);
            obj.put("size", l.sizeBytes);
            obj.put("sha256", l.sha256);
            obj.put("elfValid", l.elfValid);
            libArr.put(obj);
        }
        root.put("nativeDigests", libArr);

        return root;
    }

    public void repackageAndEmbedManifest(File inputApk, File alignedUnsignedApk, JSONObject manifestJson) throws Exception {
        byte[] manifestBytes = manifestJson.toString(2).getBytes(StandardCharsets.UTF_8);

        CountingOutputStream cos = new CountingOutputStream(new FileOutputStream(alignedUnsignedApk));
        try (ZipFile zipIn = new ZipFile(inputApk);
             ZipOutputStream zos = new ZipOutputStream(cos)) {

            Enumeration<? extends ZipEntry> entries = zipIn.entries();
            while (entries.hasMoreElements()) {
                ZipEntry src = entries.nextElement();
                String name = src.getName();
                if (src.isDirectory()) continue;
                if (name.startsWith("META-INF/") && (name.endsWith(".SF") || name.endsWith(".RSA")
                        || name.endsWith(".DSA") || name.endsWith(".EC") || name.equals("META-INF/MANIFEST.MF"))) {
                    continue;
                }
                if ("assets/apk_protection_manifest.json".equals(name)) {
                    continue;
                }

                try (InputStream is = zipIn.getInputStream(src)) {
                    byte[] data = HashUtils.readAllBytes(is);
                    ZipEntry dst = new ZipEntry(name);
                    boolean storeUncompressed = src.getMethod() == ZipEntry.STORED
                            || "resources.arsc".equals(name)
                            || name.endsWith(".so");

                    if (storeUncompressed) {
                        dst.setMethod(ZipEntry.STORED);
                        dst.setSize(data.length);
                        dst.setCompressedSize(data.length);
                        CRC32 crc = new CRC32();
                        crc.update(data);
                        dst.setCrc(crc.getValue());

                        int align = name.endsWith(".so") ? 4096 : 4;
                        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
                        long headerWithoutExtra = cos.count + 30L + nameBytes.length;
                        int rem = (int) (headerWithoutExtra % align);
                        int pad = (align - rem) % align;
                        if (pad > 0) {
                            dst.setExtra(new byte[pad]);
                        }
                    } else {
                        dst.setMethod(ZipEntry.DEFLATED);
                    }
                    zos.putNextEntry(dst);
                    zos.write(data);
                    zos.closeEntry();
                    zos.flush();
                }
            }

            ZipEntry manifestEntry = new ZipEntry("assets/apk_protection_manifest.json");
            manifestEntry.setMethod(ZipEntry.DEFLATED);
            zos.putNextEntry(manifestEntry);
            zos.write(manifestBytes);
            zos.closeEntry();
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02X", b));
        }
        return sb.toString();
    }
}

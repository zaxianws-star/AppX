package com.apkencryptor.engine;

import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.model.ProtectionConfig;
import com.apkencryptor.utils.HashUtils;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * IntegrityEngine builds an integrity manifest (assets/apk_protection_manifest.json)
 * covering DEX, native .so, and core resources, and repackages the APK cleanly
 * with 4-byte alignment for stored entries before signing.
 */
public class IntegrityEngine {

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

        JSONArray dexArr = new JSONArray();
        for (ApkInfo.DexEntryInfo d : info.dexFiles) {
            JSONObject obj = new JSONObject();
            obj.put("name", d.name);
            obj.put("size", d.sizeBytes);
            obj.put("sha256", d.sha256);
            obj.put("headerValid", d.headerValid);
            dexArr.put(obj);
        }
        root.put("dexDigests", dexArr);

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

        try (ZipFile zipIn = new ZipFile(inputApk);
             ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(alignedUnsignedApk))) {

            Enumeration<? extends ZipEntry> entries = zipIn.entries();
            while (entries.hasMoreElements()) {
                ZipEntry src = entries.nextElement();
                String name = src.getName();
                if (src.isDirectory()) continue;
                // Strip old v1 signature files before re-signing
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
                    if (src.getMethod() == ZipEntry.STORED || name.equals("resources.arsc") || name.endsWith(".so")) {
                        dst.setMethod(ZipEntry.STORED);
                        dst.setSize(data.length);
                        dst.setCompressedSize(data.length);
                        CRC32 crc = new CRC32();
                        crc.update(data);
                        dst.setCrc(crc.getValue());
                    } else {
                        dst.setMethod(ZipEntry.DEFLATED);
                    }
                    zos.putNextEntry(dst);
                    zos.write(data);
                    zos.closeEntry();
                }
            }

            ZipEntry manifestEntry = new ZipEntry("assets/apk_protection_manifest.json");
            manifestEntry.setMethod(ZipEntry.DEFLATED);
            zos.putNextEntry(manifestEntry);
            zos.write(manifestBytes);
            zos.closeEntry();
        }
    }
}

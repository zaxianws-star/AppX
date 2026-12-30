package com.apkencryptor;

import com.apkencryptor.engine.ApkAnalyzer;
import com.apkencryptor.engine.DexProtectionEngine;
import com.apkencryptor.engine.IntegrityEngine;
import com.apkencryptor.engine.NativeProtectionEngine;
import com.apkencryptor.engine.ResourceProtectionEngine;
import com.apkencryptor.engine.SigningEngine;
import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.model.ProtectionConfig;
import com.apkencryptor.security.KeystoreHelper;
import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.Adler32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import static org.junit.Assert.*;

public class ProtectionEnginesTest {
    @Rule
    public TemporaryFolder tempFolder = new TemporaryFolder();

    private byte[] createValidSyntheticDex() {
        byte[] dex = new byte[112];
        byte[] magic = {'d', 'e', 'x', '\n', '0', '3', '5', 0};
        System.arraycopy(magic, 0, dex, 0, magic.length);
        // Set file_size at offset 32 (little-endian)
        dex[32] = 112;
        Adler32 adler = new Adler32();
        adler.update(dex, 12, dex.length - 12);
        long cs = adler.getValue();
        dex[8] = (byte) (cs & 0xFF);
        dex[9] = (byte) ((cs >> 8) & 0xFF);
        dex[10] = (byte) ((cs >> 16) & 0xFF);
        dex[11] = (byte) ((cs >> 24) & 0xFF);
        return dex;
    }

    private byte[] createValidSyntheticElf() {
        byte[] elf = new byte[64];
        elf[0] = 0x7F;
        elf[1] = 'E';
        elf[2] = 'L';
        elf[3] = 'F';
        elf[4] = 2; // 64-bit
        return elf;
    }

    private byte[] createMinimalBinaryManifest() {
        // Minimal valid AXML: ResChunk_header(XML=0x0003) + StringPool(0 strings) + StartElement("manifest") + EndElement("manifest")
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(128).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        // StringPool: empty (header 28 bytes)
        int strPoolSize = 28;
        // StartElement: 16 (ResChunk_header+line+comment) + 20 (ns, name, attrStart, attrSize, attrCount, id, class, style) = 36 bytes
        // Wait: even simpler, AXML with 1 string "manifest" (UTF-16)
        byte[] strBytes = "manifest".getBytes(StandardCharsets.UTF_16LE);
        int strChunkLen = 28 + 4 + 2 + strBytes.length + 2;
        int pad = (4 - (strChunkLen % 4)) % 4;
        strChunkLen += pad;

        int startElemLen = 36;
        int endElemLen = 24;
        int totalLen = 8 + strChunkLen + startElemLen + endElemLen;

        // XML header
        buf.putShort((short) 0x0003).putShort((short) 8).putInt(totalLen);
        // StringPool header
        buf.putShort((short) 0x0001).putShort((short) 28).putInt(strChunkLen);
        buf.putInt(1); // stringCount
        buf.putInt(0); // styleCount
        buf.putInt(0); // flags (UTF-16)
        buf.putInt(28 + 4); // stringsStart
        buf.putInt(0); // stylesStart
        buf.putInt(0); // string[0] offset
        buf.putShort((short) "manifest".length());
        buf.put(strBytes);
        buf.putShort((short) 0); // null terminator
        for (int i = 0; i < pad; i++) buf.put((byte) 0);

        // StartElement ("manifest")
        buf.putShort((short) 0x0102).putShort((short) 16).putInt(startElemLen);
        buf.putInt(1); // lineNumber
        buf.putInt(-1); // comment
        buf.putInt(-1); // ns
        buf.putInt(0); // name -> "manifest"
        buf.putShort((short) 0x0014); // attrStart
        buf.putShort((short) 0x0014); // attrSize
        buf.putShort((short) 0); // attrCount
        buf.putShort((short) 0); // idIndex
        buf.putShort((short) 0); // classIndex
        buf.putShort((short) 0); // styleIndex

        // EndElement ("manifest")
        buf.putShort((short) 0x0103).putShort((short) 16).putInt(endElemLen);
        buf.putInt(1);
        buf.putInt(-1);
        buf.putInt(-1);
        buf.putInt(0);

        byte[] out = new byte[totalLen];
        buf.flip();
        buf.get(out);
        return out;
    }

    private File createSyntheticApk() throws Exception {
        File apk = tempFolder.newFile("sample.apk");
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(apk))) {
            zos.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            zos.write(createMinimalBinaryManifest());
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("resources.arsc"));
            zos.write(new byte[]{0x02, 0x00, 0x0C, 0x00});
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("classes.dex"));
            zos.write(createValidSyntheticDex());
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("lib/arm64-v8a/libnative.so"));
            zos.write(createValidSyntheticElf());
            zos.closeEntry();
        }
        return apk;
    }

    @Test
    public void testApkAnalyzerParsesDexAndElfAccurately() throws Exception {
        File apk = createSyntheticApk();
        ApkInfo info = new ApkAnalyzer().analyze(null, apk, "sample.apk");

        assertEquals("sample.apk", info.fileName);
        assertTrue(info.hasManifest);
        assertTrue(info.hasResourcesArsc);
        assertEquals(1, info.dexFiles.size());
        assertTrue(info.dexFiles.get(0).headerValid);
        assertEquals("035", info.dexFiles.get(0).version);
        assertEquals(1, info.nativeLibs.size());
        assertTrue(info.nativeLibs.get(0).elfValid);
        assertEquals("arm64-v8a", info.nativeLibs.get(0).abi);
    }

    @Test
    public void testDexAndNativeEnginesValidateChecksumsAndElf() {
        DexProtectionEngine dexEngine = new DexProtectionEngine();
        byte[] validDex = createValidSyntheticDex();
        assertTrue(dexEngine.validateDexBytes(validDex));

        byte[] corruptDex = validDex.clone();
        corruptDex[20] ^= 0x55;
        assertFalse(dexEngine.validateDexBytes(corruptDex));

        NativeProtectionEngine nativeEngine = new NativeProtectionEngine();
        assertTrue(nativeEngine.validateElfBytes(createValidSyntheticElf()));
        assertFalse(nativeEngine.validateElfBytes(new byte[]{1, 2, 3, 4}));
    }

    @Test
    public void testResourceProtectionFlagsManifestRisks() {
        ApkInfo info = new ApkInfo();
        info.debuggableFlag = true;
        info.allowBackupFlag = true;
        info.usesCleartextTraffic = true;
        info.resourceFileCount = 12;
        info.hasResourcesArsc = true;

        ResourceProtectionEngine.ResourceResult res = new ResourceProtectionEngine().process(info, true);
        assertEquals(3, res.manifestWarnings.size());
    }

    @Test
    public void testEndToEndRepackageManifestEmbedAndApksigSigning() throws Exception {
        File inputApk = createSyntheticApk();
        ApkInfo info = new ApkAnalyzer().analyze(null, inputApk, "sample.apk");
        info.packageName = "com.example.sample";
        info.minSdk = 24;

        IntegrityEngine integrityEngine = new IntegrityEngine();
        JSONObject manifest = integrityEngine.buildProtectionManifest(info, new ProtectionConfig());

        File unsignedApk = tempFolder.newFile("unsigned.apk");
        integrityEngine.repackageAndEmbedManifest(inputApk, unsignedApk, manifest);

        File ksFile = tempFolder.newFile("test_signer.p12");
        KeystoreHelper.SigningIdentity identity = KeystoreHelper.createAndSavePkcs12(
                ksFile, "testalias", "TestPass123!".toCharArray());

        File signedApk = tempFolder.newFile("signed-protected.apk");
        SigningEngine.SigningResult signRes = new SigningEngine().signAndVerify(
                unsignedApk, signedApk, identity, 24);

        assertTrue(signRes.verified);
        assertTrue(signRes.schemeSummary.contains("v2"));

        try (ZipFile zf = new ZipFile(signedApk)) {
            ZipEntry manifestEntry = zf.getEntry("assets/apk_protection_manifest.json");
            assertNotNull(manifestEntry);
            assertNotNull(zf.getEntry("classes.dex"));
            assertNotNull(zf.getEntry("lib/arm64-v8a/libnative.so"));
            assertTrue(manifest.has("dexSummary"));
            assertEquals(1, manifest.getJSONObject("dexSummary").getInt("count"));
        }

        // Verify local file header data offsets: resources.arsc % 4 == 0 and .so % 4096 == 0
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(signedApk, "r")) {
            byte[] all = new byte[(int) raf.length()];
            raf.readFully(all);
            assertDataAlignment(all, "resources.arsc", 4);
            assertDataAlignment(all, "lib/arm64-v8a/libnative.so", 4096);
        }
    }

    private static void assertDataAlignment(byte[] zipBytes, String entryName, int align) {
        byte[] nameBytes = entryName.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i <= zipBytes.length - 30 - nameBytes.length; i++) {
            if (zipBytes[i] == 0x50 && zipBytes[i + 1] == 0x4B
                    && zipBytes[i + 2] == 0x03 && zipBytes[i + 3] == 0x04) {
                int nameLen = (zipBytes[i + 26] & 0xFF) | ((zipBytes[i + 27] & 0xFF) << 8);
                int extraLen = (zipBytes[i + 28] & 0xFF) | ((zipBytes[i + 29] & 0xFF) << 8);
                if (nameLen == nameBytes.length) {
                    boolean match = true;
                    for (int j = 0; j < nameLen; j++) {
                        if (zipBytes[i + 30 + j] != nameBytes[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) {
                        int dataOffset = i + 30 + nameLen + extraLen;
                        assertEquals("Alignment mismatch for " + entryName, 0, dataOffset % align);
                        return;
                    }
                }
            }
        }
        fail("Entry not found in ZIP: " + entryName);
    }
}

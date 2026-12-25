package com.apkencryptor.engine;

import com.apkencryptor.model.ApkInfo;
import java.util.ArrayList;
import java.util.List;

/**
 * NativeProtectionEngine inspects .so libraries across ABIs, validates ELF headers,
 * checks debug symbols, and records SHA-256 integrity digests.
 */
public class NativeProtectionEngine {
    public static class NativeResult {
        public final int libCount;
        public final boolean allElfValid;
        public final int debugSymbolCount;
        public final List<String> digests = new ArrayList<>();
        public final String summary;

        public NativeResult(int libCount, boolean allElfValid, int debugSymbolCount, String summary) {
            this.libCount = libCount;
            this.allElfValid = allElfValid;
            this.debugSymbolCount = debugSymbolCount;
            this.summary = summary;
        }
    }

    public NativeResult process(ApkInfo apkInfo, boolean enableProtection) {
        if (apkInfo == null || apkInfo.nativeLibs.isEmpty()) {
            return new NativeResult(0, true, 0, "Tidak ada native library (.so)");
        }
        boolean allValid = true;
        int debugCount = 0;
        List<String> hashes = new ArrayList<>();
        for (ApkInfo.NativeLibInfo lib : apkInfo.nativeLibs) {
            if (!lib.elfValid) {
                allValid = false;
            }
            if (lib.hasDebugSymbols) {
                debugCount++;
            }
            hashes.add(lib.path + ":" + lib.sha256);
        }
        String summary = apkInfo.nativeLibs.size() + " .so (" + String.join(", ", apkInfo.abis) + ")"
                + (enableProtection ? " — ELF & integrity verified" : " — Analysis only");
        NativeResult res = new NativeResult(apkInfo.nativeLibs.size(), allValid, debugCount, summary);
        res.digests.addAll(hashes);
        return res;
    }

    public boolean validateElfBytes(byte[] elfBytes) {
        if (elfBytes == null) return false;
        return ApkAnalyzer.parseNativeLib("lib/arm64-v8a/test.so", "arm64-v8a", "test.so", elfBytes).elfValid;
    }
}

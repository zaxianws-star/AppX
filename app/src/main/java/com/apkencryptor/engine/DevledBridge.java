package com.apkencryptor.engine;

import java.util.zip.Adler32;

/**
 * JNI bridge to libdevled.so for native DEX & ELF header verification.
 * Falls back cleanly in JVM unit tests when native library is not loaded.
 */
public final class DevledBridge {
    private static final boolean LOADED;

    static {
        boolean ok = false;
        try {
            System.loadLibrary("devled");
            ok = true;
        } catch (Throwable ignored) {
            ok = false;
        }
        LOADED = ok;
    }

    private DevledBridge() {}

    public static boolean isNativeLoaded() {
        return LOADED;
    }

    public static boolean verifyDexHeader(byte[] dexBytes) {
        if (dexBytes == null || dexBytes.length < 40) return false;
        if (LOADED) {
            try {
                return nativeVerifyDexHeader(dexBytes);
            } catch (Throwable ignored) {
            }
        }
        if (dexBytes[0] != 'd' || dexBytes[1] != 'e' || dexBytes[2] != 'x'
                || dexBytes[3] != '\n' || dexBytes[7] != 0) {
            return false;
        }
        long stored = (dexBytes[8] & 0xFFL)
                | ((dexBytes[9] & 0xFFL) << 8)
                | ((dexBytes[10] & 0xFFL) << 16)
                | ((dexBytes[11] & 0xFFL) << 24);
        Adler32 adler = new Adler32();
        adler.update(dexBytes, 12, dexBytes.length - 12);
        return stored == adler.getValue();
    }

    public static boolean verifyElfHeader(byte[] elfBytes) {
        if (elfBytes == null || elfBytes.length < 16) return false;
        if (LOADED) {
            try {
                return nativeVerifyElfHeader(elfBytes);
            } catch (Throwable ignored) {
            }
        }
        return elfBytes[0] == 0x7F && elfBytes[1] == 'E' && elfBytes[2] == 'L' && elfBytes[3] == 'F';
    }

    private static native boolean nativeVerifyDexHeader(byte[] dexBytes);
    private static native boolean nativeVerifyElfHeader(byte[] elfBytes);
}

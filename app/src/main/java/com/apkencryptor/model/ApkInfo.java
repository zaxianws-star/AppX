package com.apkencryptor.model;

import java.util.ArrayList;
import java.util.List;

public class ApkInfo {
    public String fileName = "";
    public String filePath = "";
    public long apkSizeBytes = 0;

    public String packageName = "";
    public String versionName = "";
    public long versionCode = 0;
    public int minSdk = 0;
    public int targetSdk = 0;
    public boolean debuggableFlag = false;
    public boolean allowBackupFlag = false;
    public boolean usesCleartextTraffic = false;

    public String signatureStatus = "Unknown";
    public String certSha256 = "";
    public boolean v1Signed = false;
    public boolean v2Signed = false;
    public boolean v3Signed = false;

    public final List<DexEntryInfo> dexFiles = new ArrayList<>();
    public long totalDexSizeBytes = 0;

    public final List<NativeLibInfo> nativeLibs = new ArrayList<>();
    public final List<String> abis = new ArrayList<>();
    public long totalNativeSizeBytes = 0;

    public int resourceFileCount = 0;
    public boolean hasResourcesArsc = false;
    public boolean hasManifest = false;

    public static class DexEntryInfo {
        public String name;
        public long sizeBytes;
        public String version;
        public boolean headerValid;
        public String sha256;
    }

    public static class NativeLibInfo {
        public String path;
        public String abi;
        public String name;
        public long sizeBytes;
        public boolean elfValid;
        public boolean hasDebugSymbols;
        public String sha256;
    }
}

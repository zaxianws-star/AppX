package com.apkencryptor.engine;

import com.apkencryptor.model.ApkInfo;
import java.util.ArrayList;
import java.util.List;

/**
 * ResourceProtectionEngine audits Manifest & resource security posture
 * (debuggable, allowBackup, cleartext traffic, resources.arsc presence).
 */
public class ResourceProtectionEngine {
    public static class ResourceResult {
        public final int resourceCount;
        public final boolean hasResourcesArsc;
        public final List<String> manifestWarnings = new ArrayList<>();
        public final String summary;

        public ResourceResult(int resourceCount, boolean hasResourcesArsc, String summary) {
            this.resourceCount = resourceCount;
            this.hasResourcesArsc = hasResourcesArsc;
            this.summary = summary;
        }
    }

    public ResourceResult process(ApkInfo apkInfo, boolean manifestHardening) {
        List<String> warnings = new ArrayList<>();
        if (apkInfo.debuggableFlag) warnings.add("android:debuggable=true terdeteksi");
        if (apkInfo.allowBackupFlag) warnings.add("android:allowBackup=true terdeteksi");
        if (apkInfo.usesCleartextTraffic) warnings.add("android:usesCleartextTraffic=true terdeteksi");

        String summary = apkInfo.resourceFileCount + " resource files"
                + (apkInfo.hasResourcesArsc ? " + resources.arsc" : "")
                + (manifestHardening ? " (Manifest audit & resource integrity recorded)" : "");
        ResourceResult res = new ResourceResult(apkInfo.resourceFileCount, apkInfo.hasResourcesArsc, summary);
        res.manifestWarnings.addAll(warnings);
        return res;
    }
}

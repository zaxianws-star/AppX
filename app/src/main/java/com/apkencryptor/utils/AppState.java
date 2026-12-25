package com.apkencryptor.utils;

import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.model.ProtectionConfig;

public class AppState {
    private static final AppState INSTANCE = new AppState();

    public ApkInfo importedApk;
    public final ProtectionConfig protectionConfig = new ProtectionConfig();
    public BuildRecord lastBuildRecord;
    public String customKeystorePath;
    public String customKeystoreAlias;
    public String customKeystorePassword;

    private AppState() {}

    public static AppState get() {
        return INSTANCE;
    }
}

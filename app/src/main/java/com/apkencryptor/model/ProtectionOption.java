package com.apkencryptor.model;

public class ProtectionOption {
    public final String id;
    public final String title;
    public final String description;
    public final String statusLabel;
    public boolean enabled;

    public ProtectionOption(String id, String title, String description, String statusLabel, boolean enabled) {
        this.id = id;
        this.title = title;
        this.description = description;
        this.statusLabel = statusLabel;
        this.enabled = enabled;
    }
}

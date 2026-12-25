package com.apkencryptor.model;

public class ProcessStage {
    public enum Status {
        PENDING,
        RUNNING,
        DONE,
        FAILED,
        SKIPPED
    }

    public final int index;
    public final String name;
    public Status status = Status.PENDING;
    public String detail = "Menunggu";

    public ProcessStage(int index, String name) {
        this.index = index;
        this.name = name;
    }
}

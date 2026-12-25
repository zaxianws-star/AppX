package com.apkencryptor.security;

import android.content.Context;
import android.content.SharedPreferences;
import com.apkencryptor.model.BuildRecord;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;

public class BuildHistoryStore {
    private static final String PREFS = "apk_encryptor_history";
    private static final String KEY_RECORDS = "records_json";

    private final SharedPreferences prefs;

    public BuildHistoryStore(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public synchronized void addRecord(BuildRecord record) {
        List<BuildRecord> list = getRecords();
        list.add(0, record);
        if (list.size() > 50) {
            list = list.subList(0, 50);
        }
        saveAll(list);
    }

    public synchronized List<BuildRecord> getRecords() {
        List<BuildRecord> out = new ArrayList<>();
        String raw = prefs.getString(KEY_RECORDS, "[]");
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                BuildRecord r = new BuildRecord();
                r.id = o.optString("id", "");
                r.timestamp = o.optLong("timestamp", 0);
                r.originalApkName = o.optString("originalApkName", "");
                r.packageName = o.optString("packageName", "");
                r.outputApkPath = o.optString("outputApkPath", "");
                r.originalSizeBytes = o.optLong("originalSizeBytes", 0);
                r.outputSizeBytes = o.optLong("outputSizeBytes", 0);
                r.signatureStatus = o.optString("signatureStatus", "");
                r.integrityStatus = o.optString("integrityStatus", "");
                r.buildStatus = o.optString("buildStatus", "");
                r.reportJson = o.optString("reportJson", "");
                out.add(r);
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    public synchronized void clear() {
        prefs.edit().remove(KEY_RECORDS).apply();
    }

    private void saveAll(List<BuildRecord> list) {
        JSONArray arr = new JSONArray();
        for (BuildRecord r : list) {
            try {
                JSONObject o = new JSONObject();
                o.put("id", r.id);
                o.put("timestamp", r.timestamp);
                o.put("originalApkName", r.originalApkName);
                o.put("packageName", r.packageName);
                o.put("outputApkPath", r.outputApkPath);
                o.put("originalSizeBytes", r.originalSizeBytes);
                o.put("outputSizeBytes", r.outputSizeBytes);
                o.put("signatureStatus", r.signatureStatus);
                o.put("integrityStatus", r.integrityStatus);
                o.put("buildStatus", r.buildStatus);
                o.put("reportJson", r.reportJson);
                arr.put(o);
            } catch (Exception ignored) {
            }
        }
        prefs.edit().putString(KEY_RECORDS, arr.toString()).apply();
    }
}

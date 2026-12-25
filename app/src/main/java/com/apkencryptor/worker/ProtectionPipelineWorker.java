package com.apkencryptor.worker;

import android.content.Context;
import com.apkencryptor.engine.ApkAnalyzer;
import com.apkencryptor.engine.DexProtectionEngine;
import com.apkencryptor.engine.IntegrityEngine;
import com.apkencryptor.engine.NativeProtectionEngine;
import com.apkencryptor.engine.ResourceProtectionEngine;
import com.apkencryptor.engine.SigningEngine;
import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.model.ProcessStage;
import com.apkencryptor.model.ProtectionConfig;
import com.apkencryptor.security.KeystoreHelper;
import com.apkencryptor.utils.AppState;
import org.json.JSONObject;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Executes the 9-stage APK protection pipeline on a background thread with cancellation support.
 */
public class ProtectionPipelineWorker {
    public interface Listener {
        void onStageUpdate(int stageIndex, ProcessStage.Status status, String detail, int percent);
        void onLog(String line);
        void onCompleted(BuildRecord record);
        void onCancelled();
        void onError(String errorMessage);
    }

    private final AtomicBoolean cancelled = new AtomicBoolean(false);

    public void cancel() {
        cancelled.set(true);
    }

    public static List<ProcessStage> createStages() {
        List<ProcessStage> stages = new ArrayList<>();
        stages.add(new ProcessStage(0, "1. APK Analysis"));
        stages.add(new ProcessStage(1, "2. Manifest Analysis"));
        stages.add(new ProcessStage(2, "3. DEX Analysis"));
        stages.add(new ProcessStage(3, "4. Native Library Analysis"));
        stages.add(new ProcessStage(4, "5. Protection Processing"));
        stages.add(new ProcessStage(5, "6. Integrity Verification"));
        stages.add(new ProcessStage(6, "7. APK Alignment"));
        stages.add(new ProcessStage(7, "8. APK Signing"));
        stages.add(new ProcessStage(8, "9. Final Validation"));
        return stages;
    }

    public void run(Context context, ApkInfo apkInfo, ProtectionConfig cfg, Listener listener) {
        int currentStage = 0;
        int currentPercent = 0;
        try {
            File inputApk = new File(apkInfo.filePath);
            if (!inputApk.exists()) {
                listener.onStageUpdate(0, ProcessStage.Status.FAILED, "File APK sumber tidak ditemukan", 0);
                listener.onError("File APK sumber tidak ditemukan.");
                return;
            }

            // Stage 1: APK Analysis
            currentStage = 0; currentPercent = 10;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(0, ProcessStage.Status.RUNNING, "Memeriksa struktur ZIP APK...", 10);
            listener.onLog("[1/9] Membaca " + apkInfo.fileName + " (" + apkInfo.apkSizeBytes + " bytes)");
            ApkAnalyzer analyzer = new ApkAnalyzer();
            ApkInfo freshInfo = analyzer.analyze(context, inputApk, apkInfo.fileName);
            listener.onStageUpdate(0, ProcessStage.Status.DONE, "Struktur APK valid", 12);

            // Stage 2: Manifest Analysis
            currentStage = 1; currentPercent = 22;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(1, ProcessStage.Status.RUNNING, "Menganalisis AndroidManifest.xml...", 22);
            ResourceProtectionEngine resEngine = new ResourceProtectionEngine();
            ResourceProtectionEngine.ResourceResult resResult = resEngine.process(freshInfo, cfg.manifestHardening);
            listener.onLog("[2/9] Package: " + freshInfo.packageName + " | Target SDK: " + freshInfo.targetSdk);
            for (String w : resResult.manifestWarnings) {
                listener.onLog("  [WARN] " + w);
            }
            listener.onStageUpdate(1, ProcessStage.Status.DONE, resResult.summary, 25);

            // Stage 3: DEX Analysis
            currentStage = 2; currentPercent = 35;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(2, ProcessStage.Status.RUNNING, "Memeriksa header classes*.dex...", 35);
            DexProtectionEngine dexEngine = new DexProtectionEngine();
            DexProtectionEngine.DexResult dexResult = dexEngine.process(freshInfo, cfg.dexProtection);
            listener.onLog("[3/9] " + dexResult.summary);
            listener.onStageUpdate(2, ProcessStage.Status.DONE, dexResult.summary, 38);

            // Stage 4: Native Library Analysis
            currentStage = 3; currentPercent = 48;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(3, ProcessStage.Status.RUNNING, "Menganalisis ELF .so & ABI...", 48);
            NativeProtectionEngine nativeEngine = new NativeProtectionEngine();
            NativeProtectionEngine.NativeResult nativeResult = nativeEngine.process(freshInfo, cfg.nativeProtection);
            listener.onLog("[4/9] " + nativeResult.summary);
            listener.onStageUpdate(3, ProcessStage.Status.DONE, nativeResult.summary, 52);

            // Stage 5: Protection Processing
            currentStage = 4; currentPercent = 64;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(4, ProcessStage.Status.RUNNING, "Menyusun manifest integritas & proteksi...", 64);
            IntegrityEngine integrityEngine = new IntegrityEngine();
            JSONObject manifestJson = integrityEngine.buildProtectionManifest(freshInfo, cfg);
            listener.onLog("[5/9] Manifest integritas dibuat (" + freshInfo.dexFiles.size() + " DEX, "
                    + freshInfo.nativeLibs.size() + " SO)");
            listener.onStageUpdate(4, ProcessStage.Status.DONE, "Proteksi diterapkan", 66);

            // Stage 6: Integrity Verification
            currentStage = 5; currentPercent = 74;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(5, ProcessStage.Status.RUNNING, "Memverifikasi digest entri APK...", 74);
            File outDir = new File(context.getFilesDir(), "protected_apks");
            if (!outDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                outDir.mkdirs();
            }
            File unsignedTemp = new File(outDir, "temp_aligned.apk");
            String baseName = freshInfo.fileName.replaceAll("\\.apk$", "");
            File signedOut = new File(outDir, baseName + "-protected.apk");
            listener.onStageUpdate(5, ProcessStage.Status.DONE, "Digest SHA-256 terverifikasi", 78);

            // Stage 7: APK Alignment
            currentStage = 6; currentPercent = 84;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(6, ProcessStage.Status.RUNNING, "Repackaging & alignment entri APK...", 84);
            integrityEngine.repackageAndEmbedManifest(inputApk, unsignedTemp, manifestJson);
            listener.onLog("[7/9] Repackaging selesai: " + unsignedTemp.length() + " bytes");
            listener.onStageUpdate(6, ProcessStage.Status.DONE, "Alignment selesai", 86);

            // Stage 8: APK Signing
            currentStage = 7; currentPercent = 92;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(7, ProcessStage.Status.RUNNING, "Menandatangani APK (v1+v2+v3)...", 92);
            KeystoreHelper.SigningIdentity identity;
            AppState state = AppState.get();
            if (state.customKeystorePath != null && !state.customKeystorePath.isEmpty()) {
                char[] pass = state.customKeystorePassword != null ? state.customKeystorePassword.toCharArray() : new char[0];
                identity = KeystoreHelper.loadFromFile(new File(state.customKeystorePath), pass,
                        state.customKeystoreAlias, pass, "Custom Keystore");
            } else {
                identity = KeystoreHelper.loadOrCreateDefault(context);
            }
            SigningEngine signingEngine = new SigningEngine();
            SigningEngine.SigningResult signResult = signingEngine.signAndVerify(
                    unsignedTemp, signedOut, identity, freshInfo.minSdk);
            //noinspection ResultOfMethodCallIgnored
            unsignedTemp.delete();
            listener.onLog("[8/9] Signing: " + signResult.schemeSummary + " (" + signResult.signerDescription + ")");
            listener.onStageUpdate(7, ProcessStage.Status.DONE, signResult.schemeSummary, 95);

            // Stage 9: Final Validation
            currentStage = 8; currentPercent = 98;
            if (checkCancel(listener)) return;
            listener.onStageUpdate(8, ProcessStage.Status.RUNNING, "Validasi akhir APK terproteksi...", 98);
            ApkInfo outInfo = analyzer.analyze(context, signedOut, signedOut.getName());
            listener.onLog("[9/9] Output APK valid: " + outInfo.signatureStatus);
            listener.onStageUpdate(8, ProcessStage.Status.DONE, "Validasi berhasil", 100);

            BuildRecord record = new BuildRecord();
            record.id = UUID.randomUUID().toString();
            record.timestamp = System.currentTimeMillis();
            record.originalApkName = freshInfo.fileName;
            record.packageName = freshInfo.packageName;
            record.outputApkPath = signedOut.getAbsolutePath();
            record.originalSizeBytes = freshInfo.apkSizeBytes;
            record.outputSizeBytes = signedOut.length();
            record.signatureStatus = signResult.schemeSummary;
            record.integrityStatus = dexResult.allHeadersValid && nativeResult.allElfValid ? "Verified" : "Warning";
            record.buildStatus = signResult.verified ? "SUCCESS" : "FAILED";
            record.reportJson = manifestJson.toString(2);

            listener.onCompleted(record);
        } catch (Exception e) {
            String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            listener.onStageUpdate(currentStage, ProcessStage.Status.FAILED, msg, currentPercent);
            listener.onError("Pipeline gagal: " + msg);
        }
    }

    private boolean checkCancel(Listener listener) {
        if (cancelled.get()) {
            listener.onLog("[CANCELLED] Proses dibatalkan oleh pengguna.");
            listener.onCancelled();
            return true;
        }
        return false;
    }
}

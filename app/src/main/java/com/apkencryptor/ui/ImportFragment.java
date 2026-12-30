package com.apkencryptor.ui;

import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import android.widget.Toast;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import com.apkencryptor.MainActivity;
import com.apkencryptor.R;
import com.apkencryptor.engine.ApkAnalyzer;
import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.utils.AppState;
import com.apkencryptor.utils.FormatUtils;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.Executors;

public class ImportFragment extends Fragment {
    private View cardApkInfo;
    private TextView tvPkgName, tvSigBadge, tvFileVersion, tvMinSdk, tvTargetSdk, tvApkSize, tvCertSha;
    private TextView tvDexSummary, tvNativeSummary, tvResourceSummary;

    private final ActivityResultLauncher<String[]> apkPicker = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(),
            uri -> {
                if (uri != null) {
                    importAndAnalyze(uri);
                }
            }
    );

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_import, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        cardApkInfo = view.findViewById(R.id.cardApkInfo);
        tvPkgName = view.findViewById(R.id.tvPkgName);
        tvSigBadge = view.findViewById(R.id.tvSigBadge);
        tvFileVersion = view.findViewById(R.id.tvFileVersion);
        tvMinSdk = view.findViewById(R.id.tvMinSdk);
        tvTargetSdk = view.findViewById(R.id.tvTargetSdk);
        tvApkSize = view.findViewById(R.id.tvApkSize);
        tvCertSha = view.findViewById(R.id.tvCertSha);
        tvDexSummary = view.findViewById(R.id.tvDexSummary);
        tvNativeSummary = view.findViewById(R.id.tvNativeSummary);
        tvResourceSummary = view.findViewById(R.id.tvResourceSummary);

        view.findViewById(R.id.btnImportApk).setOnClickListener(v ->
                apkPicker.launch(new String[]{"application/vnd.android.package-archive", "*/*"}));

        view.findViewById(R.id.btnGoToProcess).setOnClickListener(v -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).navigateToTab(R.id.nav_process);
            }
        });

        if (AppState.get().importedApk != null) {
            renderApkInfo(AppState.get().importedApk);
        }
    }

    private void importAndAnalyze(Uri uri) {
        Toast.makeText(requireContext(), "Membaca & menganalisis APK...", Toast.LENGTH_SHORT).show();
        Executors.newSingleThreadExecutor().execute(() -> {
            try {
                String displayName = queryDisplayName(uri);
                File importDir = new File(requireContext().getFilesDir(), "imported_apks");
                if (!importDir.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    importDir.mkdirs();
                }
                File copy = new File(importDir, "source_target.apk");
                try (InputStream is = requireContext().getContentResolver().openInputStream(uri);
                     FileOutputStream fos = new FileOutputStream(copy)) {
                    if (is == null) throw new IllegalStateException("Gagal membuka stream file");
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = is.read(buf)) > 0) {
                        fos.write(buf, 0, n);
                    }
                }

                ApkInfo info = new ApkAnalyzer().analyze(requireContext(), copy, displayName);
                AppState.get().importedApk = info;

                if (isAdded()) {
                    requireActivity().runOnUiThread(() -> renderApkInfo(info));
                }
            } catch (Exception e) {
                if (isAdded()) {
                    requireActivity().runOnUiThread(() ->
                            Toast.makeText(requireContext(), "Gagal analisis APK: " + e.getMessage(), Toast.LENGTH_LONG).show());
                }
            }
        });
    }

    private void renderApkInfo(ApkInfo info) {
        cardApkInfo.setVisibility(View.VISIBLE);
        tvPkgName.setText(info.packageName.isEmpty() ? info.fileName : info.packageName);
        tvSigBadge.setText(info.signatureStatus);
        tvFileVersion.setText(info.fileName + " • v" + (info.versionName.isEmpty() ? "-" : info.versionName)
                + " (Code " + info.versionCode + ")");
        tvMinSdk.setText(String.valueOf(info.minSdk));
        tvTargetSdk.setText(String.valueOf(info.targetSdk));
        tvApkSize.setText(FormatUtils.formatBytes(info.apkSizeBytes));

        if (!info.certSha256.isEmpty()) {
            tvCertSha.setVisibility(View.VISIBLE);
            tvCertSha.setText("Cert SHA-256: " + info.certSha256.substring(0, Math.min(32, info.certSha256.length())) + "...");
        } else {
            tvCertSha.setVisibility(View.GONE);
        }

        int validDex = 0;
        for (ApkInfo.DexEntryInfo d : info.dexFiles) {
            if (d.headerValid) validDex++;
        }
        tvDexSummary.setText("DEX (Unified): " + info.dexFiles.size() + " file ("
                + validDex + " valid • " + FormatUtils.formatBytes(info.totalDexSizeBytes) + ")");

        if (info.nativeLibs.isEmpty()) {
            tvNativeSummary.setText("Native (.so): Tidak ada");
        } else {
            StringBuilder libs = new StringBuilder();
            libs.append("Native (.so): ").append(info.nativeLibs.size())
                    .append(" libs (").append(String.join(", ", info.abis)).append(" • ")
                    .append(FormatUtils.formatBytes(info.totalNativeSizeBytes)).append(")");
            for (int i = 0; i < Math.min(4, info.nativeLibs.size()); i++) {
                ApkInfo.NativeLibInfo l = info.nativeLibs.get(i);
                libs.append("\n  • ").append(l.name).append(l.elfValid ? " [ELF OK]" : " [BAD ELF]");
            }
            tvNativeSummary.setText(libs.toString());
        }

        tvResourceSummary.setText("Resources: " + info.resourceFileCount + " files"
                + (info.hasResourcesArsc ? " + resources.arsc" : ""));
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = requireContext().getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) return c.getString(idx);
            }
        } catch (Exception ignored) {
        }
        return "imported.apk";
    }
}

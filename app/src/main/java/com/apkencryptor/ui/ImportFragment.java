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
import com.google.android.material.button.MaterialButton;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.Executors;

public class ImportFragment extends Fragment {
    private View cardApkInfo;
    private TextView tvApkDetails;
    private MaterialButton btnToggleDex;
    private boolean showAllDex = false;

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
        tvApkDetails = view.findViewById(R.id.tvApkDetails);
        btnToggleDex = view.findViewById(R.id.btnToggleDex);

        view.findViewById(R.id.btnImportApk).setOnClickListener(v ->
                apkPicker.launch(new String[]{"application/vnd.android.package-archive", "*/*"}));

        view.findViewById(R.id.btnGoToProcess).setOnClickListener(v -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).navigateToTab(R.id.nav_process);
            }
        });

        btnToggleDex.setOnClickListener(v -> {
            showAllDex = !showAllDex;
            if (AppState.get().importedApk != null) {
                renderApkInfo(AppState.get().importedApk);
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
                showAllDex = false;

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
        StringBuilder sb = new StringBuilder();
        sb.append("Nama File     : ").append(info.fileName).append("\n");
        sb.append("Package Name  : ").append(info.packageName.isEmpty() ? "(tidak terbaca)" : info.packageName).append("\n");
        sb.append("Version       : ").append(info.versionName.isEmpty() ? "-" : info.versionName)
                .append(" (code ").append(info.versionCode).append(")\n");
        sb.append("SDK Target    : Min ").append(info.minSdk).append(" • Target ").append(info.targetSdk).append("\n");
        sb.append("APK Size      : ").append(FormatUtils.formatBytes(info.apkSizeBytes)).append("\n");
        sb.append("Signature     : ").append(info.signatureStatus).append("\n");
        if (!info.certSha256.isEmpty()) {
            sb.append("Cert SHA-256  : ").append(info.certSha256.substring(0, Math.min(24, info.certSha256.length()))).append("...\n");
        }

        int validDex = 0;
        for (ApkInfo.DexEntryInfo d : info.dexFiles) {
            if (d.headerValid) validDex++;
        }
        sb.append("\nDEX Files     : ").append(info.dexFiles.size())
                .append(" (").append(validDex).append(" valid • ")
                .append(FormatUtils.formatBytes(info.totalDexSizeBytes)).append(")\n");

        int limit = showAllDex ? info.dexFiles.size() : Math.min(4, info.dexFiles.size());
        for (int i = 0; i < limit; i++) {
            ApkInfo.DexEntryInfo d = info.dexFiles.get(i);
            sb.append("  • ").append(d.name).append(" [v").append(d.version).append("] ")
                    .append(d.headerValid ? "VALID" : "INVALID").append("\n");
        }
        if (!showAllDex && info.dexFiles.size() > 4) {
            sb.append("  ... +").append(info.dexFiles.size() - 4).append(" file DEX lainnya\n");
        }

        if (info.dexFiles.size() > 4) {
            btnToggleDex.setVisibility(View.VISIBLE);
            btnToggleDex.setText(showAllDex ? "Ringkas Daftar DEX" : "Lihat Semua " + info.dexFiles.size() + " DEX");
        } else {
            btnToggleDex.setVisibility(View.GONE);
        }

        sb.append("\nNative (.so)  : ").append(info.nativeLibs.size())
                .append(" libs (").append(FormatUtils.formatBytes(info.totalNativeSizeBytes)).append(")\n");
        sb.append("ABI           : ").append(info.abis.isEmpty() ? "None" : String.join(", ", info.abis)).append("\n");
        for (ApkInfo.NativeLibInfo l : info.nativeLibs) {
            sb.append("  • ").append(l.abi).append("/").append(l.name)
                    .append(l.elfValid ? " [ELF OK]" : " [BAD ELF]")
                    .append(l.hasDebugSymbols ? " [DEBUG]" : "").append("\n");
        }
        tvApkDetails.setText(sb.toString().trim());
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

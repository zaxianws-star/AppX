package com.apkencryptor.ui;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.core.content.FileProvider;
import androidx.fragment.app.Fragment;
import com.apkencryptor.R;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.utils.AppState;
import com.apkencryptor.utils.FormatUtils;
import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;

public class OutputFragment extends Fragment {
    private BuildRecord record;

    private final ActivityResultLauncher<String> exportLauncher = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("application/vnd.android.package-archive"),
            uri -> {
                if (uri != null && record != null) {
                    exportToUri(uri);
                }
            }
    );

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_output, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        record = AppState.get().lastBuildRecord;
        TextView tvBadge = view.findViewById(R.id.tvOutputBadge);
        TextView tvDetails = view.findViewById(R.id.tvOutputDetails);

        if (record == null) {
            tvDetails.setText("Belum ada hasil build.");
            return;
        }

        tvBadge.setText("BUILD " + record.buildStatus);
        File outFile = new File(record.outputApkPath);
        String details = "Original APK  : " + record.originalApkName + "\n"
                + "Protected APK : " + outFile.getName() + "\n"
                + "Package Name  : " + (record.packageName.isEmpty() ? "-" : record.packageName) + "\n"
                + "Original Size : " + FormatUtils.formatBytes(record.originalSizeBytes) + "\n"
                + "Output Size   : " + FormatUtils.formatBytes(record.outputSizeBytes) + "\n"
                + "Signature     : " + record.signatureStatus + "\n"
                + "Integrity     : " + record.integrityStatus + "\n"
                + "Build Status  : " + record.buildStatus;
        tvDetails.setText(details);

        view.findViewById(R.id.btnExportApk).setOnClickListener(v -> {
            if (!outFile.exists()) {
                Toast.makeText(requireContext(), "File output APK tidak ditemukan.", Toast.LENGTH_SHORT).show();
                return;
            }
            exportLauncher.launch(outFile.getName());
        });

        view.findViewById(R.id.btnShareApk).setOnClickListener(v -> shareApk(outFile));
        view.findViewById(R.id.btnViewReport).setOnClickListener(v -> showReportDialog());
    }

    private void exportToUri(Uri uri) {
        File outFile = new File(record.outputApkPath);
        try (FileInputStream fis = new FileInputStream(outFile);
             OutputStream os = requireContext().getContentResolver().openOutputStream(uri)) {
            if (os == null) throw new IllegalStateException("Tidak dapat menulis ke tujuan");
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) > 0) {
                os.write(buf, 0, n);
            }
            Toast.makeText(requireContext(), "APK berhasil diekspor!", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(requireContext(), "Gagal export: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void shareApk(File outFile) {
        if (!outFile.exists()) {
            Toast.makeText(requireContext(), "File output APK tidak ditemukan.", Toast.LENGTH_SHORT).show();
            return;
        }
        Uri contentUri = FileProvider.getUriForFile(
                requireContext(),
                requireContext().getPackageName() + ".fileprovider",
                outFile
        );
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("application/vnd.android.package-archive");
        intent.putExtra(Intent.EXTRA_STREAM, contentUri);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(Intent.createChooser(intent, "Share Protected APK"));
    }

    private void showReportDialog() {
        ScrollView sv = new ScrollView(requireContext());
        TextView tv = new TextView(requireContext());
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad, pad, pad);
        tv.setText(record.reportJson == null || record.reportJson.isEmpty() ? "Tidak ada laporan." : record.reportJson);
        tv.setTextSize(12);
        sv.addView(tv);

        new AlertDialog.Builder(requireContext())
                .setTitle("Protection Report")
                .setView(sv)
                .setPositiveButton("Tutup", null)
                .show();
    }
}

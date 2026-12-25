package com.apkencryptor.ui;

import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.fragment.app.Fragment;
import com.apkencryptor.R;
import com.apkencryptor.security.BuildHistoryStore;
import com.apkencryptor.security.KeystoreHelper;
import com.apkencryptor.utils.AppState;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

public class SettingsFragment extends Fragment {
    private TextView tvKeystoreStatus;

    private final ActivityResultLauncher<String[]> keystorePicker = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(),
            uri -> {
                if (uri != null) {
                    promptKeystoreCredentials(uri);
                }
            }
    );

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_settings, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        tvKeystoreStatus = view.findViewById(R.id.tvKeystoreStatus);
        updateStatusLabel();

        view.findViewById(R.id.btnImportKeystore).setOnClickListener(v ->
                keystorePicker.launch(new String[]{"application/x-pkcs12", "*/*"}));

        view.findViewById(R.id.btnResetKeystore).setOnClickListener(v -> {
            AppState.get().customKeystorePath = null;
            AppState.get().customKeystoreAlias = null;
            AppState.get().customKeystorePassword = null;
            updateStatusLabel();
            Toast.makeText(requireContext(), "Beralih ke Local Auto-Keystore.", Toast.LENGTH_SHORT).show();
        });

        view.findViewById(R.id.btnClearHistory).setOnClickListener(v -> {
            new BuildHistoryStore(requireContext()).clear();
            AppState.get().lastBuildRecord = null;
            deleteDir(new File(requireContext().getFilesDir(), "protected_apks"));
            deleteDir(new File(requireContext().getFilesDir(), "imported_apks"));
            Toast.makeText(requireContext(), "Riwayat dan cache build dibersihkan.", Toast.LENGTH_SHORT).show();
        });
    }

    private void promptKeystoreCredentials(Uri uri) {
        LinearLayout layout = new LinearLayout(requireContext());
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, 0);

        EditText etAlias = new EditText(requireContext());
        etAlias.setHint("Key Alias (opsional)");
        layout.addView(etAlias);

        EditText etPass = new EditText(requireContext());
        etPass.setHint("Keystore Password");
        etPass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        layout.addView(etPass);

        new AlertDialog.Builder(requireContext())
                .setTitle("Konfigurasi Custom Keystore (.p12)")
                .setView(layout)
                .setPositiveButton("Simpan", (d, w) -> {
                    try {
                        File ksDir = new File(requireContext().getFilesDir(), "keystores");
                        if (!ksDir.exists()) ksDir.mkdirs();
                        File dst = new File(ksDir, "custom_user.p12");
                        try (InputStream is = requireContext().getContentResolver().openInputStream(uri);
                             FileOutputStream fos = new FileOutputStream(dst)) {
                            if (is == null) throw new IllegalStateException("Stream kosong");
                            byte[] buf = new byte[4096];
                            int n;
                            while ((n = is.read(buf)) > 0) fos.write(buf, 0, n);
                        }
                        String alias = etAlias.getText().toString().trim();
                        String pass = etPass.getText().toString();
                        KeystoreHelper.loadFromFile(dst, pass.toCharArray(), alias, pass.toCharArray(), "Custom PKCS12");
                        AppState.get().customKeystorePath = dst.getAbsolutePath();
                        AppState.get().customKeystoreAlias = alias;
                        AppState.get().customKeystorePassword = pass;
                        updateStatusLabel();
                        Toast.makeText(requireContext(), "Custom keystore tervalidasi!", Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(requireContext(), "Keystore tidak valid: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("Batal", null)
                .show();
    }

    private void updateStatusLabel() {
        if (AppState.get().customKeystorePath != null) {
            tvKeystoreStatus.setText("Mode: Custom PKCS12 (" + AppState.get().customKeystoreAlias + ")");
        } else {
            tvKeystoreStatus.setText("Mode: Auto-generated Local PKCS12 (RSA-2048)");
        }
    }

    private void deleteDir(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) f.delete();
        }
    }
}

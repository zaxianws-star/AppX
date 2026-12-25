package com.apkencryptor.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import android.widget.Toast;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import com.apkencryptor.BuildConfig;
import com.apkencryptor.MainActivity;
import com.apkencryptor.R;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.model.ProtectionConfig;
import com.apkencryptor.security.BuildHistoryStore;
import com.apkencryptor.utils.AppState;
import com.apkencryptor.utils.FormatUtils;
import java.util.List;

public class DashboardFragment extends Fragment {

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_dashboard, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        TextView tvToolInfo = view.findViewById(R.id.tvToolInfo);
        TextView tvTotal = view.findViewById(R.id.tvTotalProcessed);
        TextView tvProtStatus = view.findViewById(R.id.tvProtectionStatus);
        TextView tvLatest = view.findViewById(R.id.tvLatestBuildSummary);

        tvToolInfo.setText("APK Encryptor v" + BuildConfig.VERSION_NAME + " • apksig v1/v2/v3 • DEX & ELF Analyzer");

        BuildHistoryStore store = new BuildHistoryStore(requireContext());
        List<BuildRecord> records = store.getRecords();
        tvTotal.setText(String.valueOf(records.size()));

        int activeCount = countActiveProtections(AppState.get().protectionConfig);
        tvProtStatus.setText(activeCount + "/9 Aktif");

        if (!records.isEmpty()) {
            BuildRecord latest = records.get(0);
            AppState.get().lastBuildRecord = latest;
            String pkg = (latest.packageName != null && !latest.packageName.isEmpty())
                    ? latest.packageName : latest.originalApkName;
            tvLatest.setText(pkg + "\nStatus: " + latest.buildStatus
                    + " • " + FormatUtils.formatBytes(latest.outputSizeBytes)
                    + "\n" + FormatUtils.formatTimestamp(latest.timestamp));
        }

        view.findViewById(R.id.btnQuickImport).setOnClickListener(v -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).navigateToTab(R.id.nav_import);
            }
        });

        view.findViewById(R.id.btnViewLastOutput).setOnClickListener(v -> {
            if (AppState.get().lastBuildRecord == null) {
                Toast.makeText(requireContext(), "Belum ada output build.", Toast.LENGTH_SHORT).show();
                return;
            }
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).openOutputScreen();
            }
        });
    }

    private int countActiveProtections(ProtectionConfig c) {
        int n = 0;
        if (c.dexProtection) n++;
        if (c.nativeProtection) n++;
        if (c.resourceProtection) n++;
        if (c.stringObfuscation) n++;
        if (c.codeObfuscation) n++;
        if (c.apkIntegrityCheck) n++;
        if (c.manifestHardening) n++;
        if (c.debugDetection) n++;
        if (c.releaseSigning) n++;
        return n;
    }
}

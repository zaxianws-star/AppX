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
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import com.apkencryptor.MainActivity;
import com.apkencryptor.R;
import com.apkencryptor.adapter.ProcessStageAdapter;
import com.apkencryptor.model.ApkInfo;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.model.ProcessStage;
import com.apkencryptor.security.BuildHistoryStore;
import com.apkencryptor.utils.AppState;
import com.apkencryptor.worker.ProtectionPipelineWorker;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import java.util.List;
import java.util.concurrent.Executors;

public class ProcessFragment extends Fragment {
    private TextView tvStatus, tvPercent, tvEstimate, tvLog;
    private LinearProgressIndicator progressBar;
    private MaterialButton btnStart, btnCancel;
    private List<ProcessStage> stages;
    private ProcessStageAdapter adapter;
    private ProtectionPipelineWorker activeWorker;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_process, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        tvStatus = view.findViewById(R.id.tvProcessStatus);
        tvPercent = view.findViewById(R.id.tvPercent);
        tvEstimate = view.findViewById(R.id.tvStageEstimate);
        tvLog = view.findViewById(R.id.tvProcessLog);
        progressBar = view.findViewById(R.id.progressBar);
        btnStart = view.findViewById(R.id.btnStartProcess);
        btnCancel = view.findViewById(R.id.btnCancelProcess);

        RecyclerView rv = view.findViewById(R.id.rvStages);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));
        stages = ProtectionPipelineWorker.createStages();
        adapter = new ProcessStageAdapter(stages);
        rv.setAdapter(adapter);

        btnStart.setOnClickListener(v -> startProtection());
        btnCancel.setOnClickListener(v -> {
            if (activeWorker != null) {
                activeWorker.cancel();
                btnCancel.setEnabled(false);
            }
        });
    }

    private void startProtection() {
        ApkInfo apkInfo = AppState.get().importedApk;
        if (apkInfo == null) {
            Toast.makeText(requireContext(), "Silakan Import APK terlebih dahulu.", Toast.LENGTH_SHORT).show();
            return;
        }

        stages.clear();
        stages.addAll(ProtectionPipelineWorker.createStages());
        adapter.notifyDataSetChanged();
        tvLog.setText("");
        progressBar.setProgress(0);
        tvPercent.setText("0%");
        tvStatus.setText("Memproses APK...");
        btnStart.setEnabled(false);
        btnStart.setText("MEMPROSES...");
        btnCancel.setEnabled(true);

        activeWorker = new ProtectionPipelineWorker();
        Executors.newSingleThreadExecutor().execute(() ->
                activeWorker.run(requireContext().getApplicationContext(), apkInfo,
                        AppState.get().protectionConfig, new ProtectionPipelineWorker.Listener() {
                            @Override
                            public void onStageUpdate(int stageIndex, ProcessStage.Status status, String detail, int percent) {
                                if (!isAdded()) return;
                                requireActivity().runOnUiThread(() -> {
                                    ProcessStage s = stages.get(stageIndex);
                                    s.status = status;
                                    s.detail = detail;
                                    adapter.notifyItemChanged(stageIndex);
                                    progressBar.setProgress(percent);
                                    tvPercent.setText(percent + "%");
                                    tvEstimate.setText("Tahap: " + (stageIndex + 1) + "/9 • " + detail);
                                });
                            }

                            @Override
                            public void onLog(String line) {
                                if (!isAdded()) return;
                                requireActivity().runOnUiThread(() -> tvLog.append(line + "\n"));
                            }

                            @Override
                            public void onCompleted(BuildRecord record) {
                                if (!isAdded()) return;
                                new BuildHistoryStore(requireContext()).addRecord(record);
                                AppState.get().lastBuildRecord = record;
                                requireActivity().runOnUiThread(() -> {
                                    tvStatus.setText("Proteksi Selesai");
                                    btnStart.setEnabled(true);
                                    btnStart.setText("MULAI PROTEKSI");
                                    btnCancel.setEnabled(false);
                                    if (getActivity() instanceof MainActivity) {
                                        ((MainActivity) getActivity()).openOutputScreen();
                                    }
                                });
                            }

                            @Override
                            public void onCancelled() {
                                if (!isAdded()) return;
                                requireActivity().runOnUiThread(() -> {
                                    tvStatus.setText("Dibatalkan");
                                    btnStart.setEnabled(true);
                                    btnStart.setText("MULAI PROTEKSI");
                                    btnCancel.setEnabled(false);
                                });
                            }

                            @Override
                            public void onError(String errorMessage) {
                                if (!isAdded()) return;
                                requireActivity().runOnUiThread(() -> {
                                    tvStatus.setText("Gagal");
                                    tvLog.append("[ERROR] " + errorMessage + "\n");
                                    btnStart.setEnabled(true);
                                    btnStart.setText("MULAI PROTEKSI");
                                    btnCancel.setEnabled(false);
                                    Toast.makeText(requireContext(), errorMessage, Toast.LENGTH_LONG).show();
                                });
                            }
                        }));
    }
}

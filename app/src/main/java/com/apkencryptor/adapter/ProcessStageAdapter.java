package com.apkencryptor.adapter;

import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.RecyclerView;
import com.apkencryptor.R;
import com.apkencryptor.model.ProcessStage;
import java.util.List;

public class ProcessStageAdapter extends RecyclerView.Adapter<ProcessStageAdapter.VH> {
    private final List<ProcessStage> stages;

    public ProcessStageAdapter(List<ProcessStage> stages) {
        this.stages = stages;
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_process_stage, parent, false);
        return new VH(v);
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int position) {
        ProcessStage s = stages.get(position);
        h.name.setText(s.name);
        h.detail.setText(s.detail);
        h.status.setText(s.status.name());

        int colorRes;
        switch (s.status) {
            case DONE: colorRes = R.color.accent_emerald; break;
            case RUNNING: colorRes = R.color.accent_cyan; break;
            case FAILED: colorRes = R.color.accent_red; break;
            default: colorRes = R.color.text_secondary; break;
        }
        h.status.setTextColor(ContextCompat.getColor(h.itemView.getContext(), colorRes));
    }

    @Override
    public int getItemCount() {
        return stages.size();
    }

    static class VH extends RecyclerView.ViewHolder {
        final TextView name, detail, status;

        VH(View v) {
            super(v);
            name = v.findViewById(R.id.tvStageName);
            detail = v.findViewById(R.id.tvStageDetail);
            status = v.findViewById(R.id.tvStageStatus);
        }
    }
}

package com.apkencryptor.adapter;

import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;
import com.apkencryptor.R;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.utils.FormatUtils;
import java.util.List;

public class BuildHistoryAdapter extends RecyclerView.Adapter<BuildHistoryAdapter.VH> {
    public interface OnItemClickListener {
        void onClick(BuildRecord record);
    }

    private final List<BuildRecord> records;
    private final OnItemClickListener listener;

    public BuildHistoryAdapter(List<BuildRecord> records, OnItemClickListener listener) {
        this.records = records;
        this.listener = listener;
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_build_history, parent, false);
        return new VH(v);
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int position) {
        BuildRecord r = records.get(position);
        String title = (r.packageName != null && !r.packageName.isEmpty()) ? r.packageName : r.originalApkName;
        h.pkg.setText(title);
        h.status.setText(r.buildStatus);
        h.meta.setText(FormatUtils.formatTimestamp(r.timestamp)
                + " • " + FormatUtils.formatBytes(r.outputSizeBytes)
                + " • " + r.signatureStatus);
        h.itemView.setOnClickListener(v -> listener.onClick(r));
    }

    @Override
    public int getItemCount() {
        return records.size();
    }

    static class VH extends RecyclerView.ViewHolder {
        final TextView pkg, status, meta;

        VH(View v) {
            super(v);
            pkg = v.findViewById(R.id.tvHistPackage);
            status = v.findViewById(R.id.tvHistStatus);
            meta = v.findViewById(R.id.tvHistMeta);
        }
    }
}

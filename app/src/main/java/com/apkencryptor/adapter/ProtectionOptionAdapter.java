package com.apkencryptor.adapter;

import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;
import com.apkencryptor.R;
import com.apkencryptor.model.ProtectionOption;
import com.google.android.material.materialswitch.MaterialSwitch;
import java.util.List;

public class ProtectionOptionAdapter extends RecyclerView.Adapter<ProtectionOptionAdapter.VH> {
    public interface OnToggleListener {
        void onToggle(ProtectionOption option, boolean enabled);
    }

    private final List<ProtectionOption> items;
    private final OnToggleListener listener;

    public ProtectionOptionAdapter(List<ProtectionOption> items, OnToggleListener listener) {
        this.items = items;
        this.listener = listener;
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_protection_option, parent, false);
        return new VH(v);
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int position) {
        ProtectionOption opt = items.get(position);
        h.title.setText(opt.title);
        h.desc.setText(opt.description);
        h.status.setText(opt.enabled ? "AKTIF • " + opt.statusLabel : "NONAKTIF");
        h.toggle.setOnCheckedChangeListener(null);
        h.toggle.setChecked(opt.enabled);
        h.toggle.setOnCheckedChangeListener((btn, checked) -> {
            opt.enabled = checked;
            h.status.setText(checked ? "AKTIF • " + opt.statusLabel : "NONAKTIF");
            listener.onToggle(opt, checked);
        });
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    static class VH extends RecyclerView.ViewHolder {
        final TextView title, desc, status;
        final MaterialSwitch toggle;

        VH(View v) {
            super(v);
            title = v.findViewById(R.id.tvOptionTitle);
            desc = v.findViewById(R.id.tvOptionDesc);
            status = v.findViewById(R.id.tvOptionStatus);
            toggle = v.findViewById(R.id.switchOption);
        }
    }
}

package com.apkencryptor.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import com.apkencryptor.MainActivity;
import com.apkencryptor.R;
import com.apkencryptor.adapter.BuildHistoryAdapter;
import com.apkencryptor.model.BuildRecord;
import com.apkencryptor.security.BuildHistoryStore;
import com.apkencryptor.utils.AppState;
import java.util.List;

public class HistoryFragment extends Fragment {

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_history, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        RecyclerView rv = view.findViewById(R.id.rvHistory);
        TextView tvEmpty = view.findViewById(R.id.tvHistoryEmpty);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));

        List<BuildRecord> records = new BuildHistoryStore(requireContext()).getRecords();
        if (records.isEmpty()) {
            tvEmpty.setVisibility(View.VISIBLE);
        } else {
            tvEmpty.setVisibility(View.GONE);
            rv.setAdapter(new BuildHistoryAdapter(records, record -> {
                AppState.get().lastBuildRecord = record;
                if (getActivity() instanceof MainActivity) {
                    ((MainActivity) getActivity()).openOutputScreen();
                }
            }));
        }
    }
}

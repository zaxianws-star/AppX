package com.apkencryptor.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import com.apkencryptor.R;
import com.apkencryptor.adapter.ProtectionOptionAdapter;
import com.apkencryptor.model.ProtectionConfig;
import com.apkencryptor.model.ProtectionOption;
import com.apkencryptor.utils.AppState;
import java.util.ArrayList;
import java.util.List;

public class ProtectionSettingsFragment extends Fragment {

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_protection_settings, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        RecyclerView rv = view.findViewById(R.id.rvProtectionOptions);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));

        ProtectionConfig cfg = AppState.get().protectionConfig;
        List<ProtectionOption> options = new ArrayList<>();
        options.add(new ProtectionOption("dex", "DEX Protection",
                "Analisis classes*.dex & multidex, validasi checksum Adler32, serta pencatatan digest SHA-256 yang aman untuk ART.",
                "ART-Compatible", cfg.dexProtection));
        options.add(new ProtectionOption("native", "Native Library Protection",
                "Identifikasi ABI, validasi header ELF pada file .so, pemeriksaan simbol debug, dan digest integritas.",
                "ELF Verified", cfg.nativeProtection));
        options.add(new ProtectionOption("resource", "Resource Protection",
                "Verifikasi resources.arsc dan file res/ dengan digest SHA-256 dalam manifest proteksi.",
                "SHA-256 Guard", cfg.resourceProtection));
        options.add(new ProtectionOption("string", "String Obfuscation",
                "Menandai konfigurasi string hardening untuk pipeline build R8/ProGuard.",
                "R8 Policy", cfg.stringObfuscation));
        options.add(new ProtectionOption("code", "Code Obfuscation",
                "Integrasi aturan optimasi dan shrinking R8 Full Mode saat kompilasi dari source.",
                "R8 Full Mode", cfg.codeObfuscation));
        options.add(new ProtectionOption("integrity", "APK Integrity Check",
                "Menyematkan assets/apk_protection_manifest.json berisi digest seluruh DEX dan .so.",
                "Manifest Embedded", cfg.apkIntegrityCheck));
        options.add(new ProtectionOption("manifest", "Manifest Hardening",
                "Audit flag debuggable, allowBackup, dan usesCleartextTraffic pada AndroidManifest.xml.",
                "Security Audit", cfg.manifestHardening));
        options.add(new ProtectionOption("debug", "Debug Detection",
                "Mencatat status debuggable dan simbol debug ELF dalam laporan proteksi.",
                "Audit Flag", cfg.debugDetection));
        options.add(new ProtectionOption("signing", "Release Signing",
                "Penandatanganan APK v1 + v2 + v3 menggunakan Google apksig dan keystore lokal/custom.",
                "apksig v1+v2+v3", cfg.releaseSigning));

        rv.setAdapter(new ProtectionOptionAdapter(options, (opt, enabled) -> {
            switch (opt.id) {
                case "dex": cfg.dexProtection = enabled; break;
                case "native": cfg.nativeProtection = enabled; break;
                case "resource": cfg.resourceProtection = enabled; break;
                case "string": cfg.stringObfuscation = enabled; break;
                case "code": cfg.codeObfuscation = enabled; break;
                case "integrity": cfg.apkIntegrityCheck = enabled; break;
                case "manifest": cfg.manifestHardening = enabled; break;
                case "debug": cfg.debugDetection = enabled; break;
                case "signing": cfg.releaseSigning = enabled; break;
            }
        }));
    }
}

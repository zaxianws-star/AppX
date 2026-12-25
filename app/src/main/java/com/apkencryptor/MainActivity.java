package com.apkencryptor;

import android.os.Bundle;
import android.view.View;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;
import com.apkencryptor.ui.DashboardFragment;
import com.apkencryptor.ui.HistoryFragment;
import com.apkencryptor.ui.ImportFragment;
import com.apkencryptor.ui.OutputFragment;
import com.apkencryptor.ui.ProcessFragment;
import com.apkencryptor.ui.ProtectionSettingsFragment;
import com.apkencryptor.ui.SettingsFragment;
import com.google.android.material.bottomnavigation.BottomNavigationView;

public class MainActivity extends AppCompatActivity {
    private BottomNavigationView bottomNav;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        View root = findViewById(R.id.mainRoot);
        ViewCompat.setOnApplyWindowInsetsListener(root, (v, windowInsets) -> {
            Insets bars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        bottomNav = findViewById(R.id.bottomNav);
        bottomNav.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_dashboard) return switchFragment(new DashboardFragment());
            if (id == R.id.nav_import) return switchFragment(new ImportFragment());
            if (id == R.id.nav_protect) return switchFragment(new ProtectionSettingsFragment());
            if (id == R.id.nav_process) return switchFragment(new ProcessFragment());
            if (id == R.id.nav_history) return switchFragment(new HistoryFragment());
            return false;
        });

        findViewById(R.id.btnSettings).setOnClickListener(v -> openSecondaryFragment(new SettingsFragment()));

        if (savedInstanceState == null) {
            switchFragment(new DashboardFragment());
        }
    }

    public boolean switchFragment(Fragment fragment) {
        getSupportFragmentManager()
                .beginTransaction()
                .setCustomAnimations(android.R.anim.fade_in, android.R.anim.fade_out)
                .replace(R.id.fragmentContainer, fragment)
                .commit();
        return true;
    }

    public void openSecondaryFragment(Fragment fragment) {
        getSupportFragmentManager()
                .beginTransaction()
                .setCustomAnimations(android.R.anim.fade_in, android.R.anim.fade_out)
                .replace(R.id.fragmentContainer, fragment)
                .addToBackStack(null)
                .commit();
    }

    public void navigateToTab(int menuItemId) {
        bottomNav.setSelectedItemId(menuItemId);
    }

    public void openOutputScreen() {
        openSecondaryFragment(new OutputFragment());
    }
}

package com.arham.dnsvpn;

import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.Spinner;
import android.widget.TextView;
import androidx.appcompat.app.AppCompatActivity;

public class MainActivity extends AppCompatActivity {
    private Spinner dnsSpinner;
    private Button toggleBtn;
    private TextView statusText;
    private boolean isConnected = false;

    private final String[] dnsNames = {
        "AdGuard DNS (dns.adguard-dns.com - Ad Block)",
        "AdGuard Family (family.adguard-dns.com)",
        "Cloudflare DNS (1dot1dot1dot1.cloudflare-dns.com)",
        "Cloudflare Security (Malware Block)",
        "Google Public DNS (dns.google)",
        "Quad9 Security (dns.quad9.net)",
        "CleanBrowsing Family Filter"
    };

    private final String[][] dnsIps = {
        {"94.140.14.14", "94.140.15.15"},
        {"94.140.14.15", "94.140.15.16"},
        {"1.1.1.1", "1.0.0.1"},
        {"1.1.1.2", "1.0.0.2"},
        {"8.8.8.8", "8.8.4.4"},
        {"9.9.9.9", "149.112.112.112"},
        {"185.228.168.168", "185.228.169.168"}
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        dnsSpinner = findViewById(R.id.dnsSpinner);
        toggleBtn = findViewById(R.id.toggleBtn);
        statusText = findViewById(R.id.statusText);

        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, dnsNames);
        dnsSpinner.setAdapter(adapter);

        toggleBtn.setOnClickListener(v -> {
            if (!isConnected) {
                Intent intent = VpnService.prepare(this);
                if (intent != null) {
                    startActivityForResult(intent, 100);
                } else {
                    onActivityResult(100, RESULT_OK, null);
                }
            } else {
                Intent stopIntent = new Intent(this, DnsVpnService.class);
                stopIntent.setAction("STOP");
                startService(stopIntent);
                isConnected = false;
                toggleBtn.setText("CONNECT DNS");
                statusText.setText("Status: Disconnected");
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == 100 && resultCode == RESULT_OK) {
            int pos = dnsSpinner.getSelectedItemPosition();
            Intent vpnIntent = new Intent(this, DnsVpnService.class);
            vpnIntent.putExtra("PRIMARY_DNS", dnsIps[pos][0]);
            vpnIntent.putExtra("SECONDARY_DNS", dnsIps[pos][1]);
            startService(vpnIntent);
            isConnected = true;
            toggleBtn.setText("DISCONNECT");
            statusText.setText("Connected: " + dnsNames[pos]);
        }
    }
}

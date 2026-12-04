package com.arham.dnsvpn;

import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.ByteBuffer;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class DnsVpnService extends VpnService {
    private ParcelFileDescriptor vpnInterface;
    private Thread vpnThread;
    private ExecutorService executor;
    private volatile boolean isRunning = false;

    // সর্বোচ্চ অ্যাড ও ট্র্যাকার ব্লকিং ডোমেইন লিস্ট (Instant Local Sinkhole)
    private static final String[] BLOCKED_KEYWORDS = {
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "admob.com",
        "app-measurement.com", "crashlytics.com", "firebase-settings.crashlytics.com",
        "unityads.unity3d.com", "ads.unity3d.com", "applovin.com", "applvn.com",
        "ironsrc.com", "ironsource.com", "vungle.com", "chartboost.com",
        "inmobi.com", "mopub.com", "mintegral.com", "rayjump.com",
        "pangolin-sdk", "pangle.io", "bytedance.com", "startappservice.com",
        "adcolony.com", "tapjoy.com", "fyber.com", "smaato.net",
        "pubmatic.com", "rubiconproject.com", "openx.net", "criteo.com",
        "taboola.com", "outbrain.com", "adnxs.com", "adsrvr.org",
        "an.facebook.com", "ads.facebook.com", "graph.facebook.com/ads",
        "adservice.google", "pagead2.googlesyndication", "tpc.googlesyndication",
        "ads.miniclip.com", "analytics.miniclip.com", "stats.miniclip.com",
        "supersonicads.com", "kidoz.net", "pollfish.com", "yandex.ru/ads",
        "adsystem.com", "amazon-adsystem.com", "advertising.com", "adform.net"
    };

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && "STOP".equals(intent.getAction())) {
            stopVpn();
            return START_NOT_STICKY;
        }

        String dns1 = intent != null ? intent.getStringExtra("DNS1") : "94.140.14.14";
        String dns2 = intent != null ? intent.getStringExtra("DNS2") : "94.140.15.15";
        if (dns1 == null || dns1.isEmpty()) dns1 = "94.140.14.14";
        if (dns2 == null || dns2.isEmpty()) dns2 = "94.140.15.15";

        startVpn(dns1, dns2);
        return START_STICKY;
    }

    private void startVpn(final String primaryDns, final String secondaryDns) {
        stopVpn();
        try {
            Builder builder = new Builder();
            builder.setSession("ARHAM DNS Guard Ultra");
            builder.setMtu(1500);

            // IPv4 ইন্টারফেস ও DNS রুট
            builder.addAddress("10.0.0.2", 32);
            builder.addDnsServer(primaryDns);
            builder.addDnsServer(secondaryDns);
            builder.addRoute(primaryDns, 32);
            builder.addRoute(secondaryDns, 32);

            // IPv6 লিক সম্পূর্ণ লক করা
            builder.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128);
            builder.addDnsServer("2a10:50c0::ad1:ff");
            builder.addRoute("2a10:50c0::ad1:ff", 128);

            // নিজের অ্যাপকে VPN লুপ থেকে বাইরে রাখা যাতে DoH কানেকশন নির্বিঘ্নে চলে
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (Exception ignored) {}

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }

            vpnInterface = builder.establish();
            if (vpnInterface == null) return;

            isRunning = true;
            executor = Executors.newFixedThreadPool(16);
            vpnThread = new Thread(() -> runDnsListener(primaryDns, secondaryDns));
            vpnThread.start();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void runDnsListener(final String dns1, final String dns2) {
        FileInputStream in = new FileInputStream(vpnInterface.getFileDescriptor());
        final FileOutputStream out = new FileOutputStream(vpnInterface.getFileDescriptor());
        byte[] packet = new byte[32767];

        while (isRunning) {
            try {
                int length = in.read(packet);
                if (length <= 0) continue;

                final byte[] reqCopy = new byte[length];
                System.arraycopy(packet, 0, reqCopy, 0, length);

                executor.execute(() -> handlePacket(reqCopy, out, dns1, dns2));
            } catch (Exception e) {
                if (isRunning) e.printStackTrace();
                break;
            }
        }
    }

    private void handlePacket(byte[] reqPacket, FileOutputStream out, String dns1, String dns2) {
        try {
            int ipVersion = (reqPacket[0] >> 4) & 0xF;
            if (ipVersion != 4) return; // IPv6 রিকোয়েস্ট ড্রপ

            int ipHeaderLen = (reqPacket[0] & 0xF) * 4;
            int protocol = reqPacket[9] & 0xFF;

            // UDP পোর্ট 53 (DNS) প্রসেসিং
            if (protocol == 17 && reqPacket.length >= ipHeaderLen + 8) {
                int destPort = ((reqPacket[ipHeaderLen + 2] & 0xFF) << 8) | (reqPacket[ipHeaderLen + 3] & 0xFF);
                if (destPort == 53) {
                    int udpPayloadOffset = ipHeaderLen + 8;
                    int dnsQueryLen = reqPacket.length - udpPayloadOffset;
                    if (dnsQueryLen <= 12) return;

                    byte[] dnsQuery = new byte[dnsQueryLen];
                    System.arraycopy(reqPacket, udpPayloadOffset, dnsQuery, 0, dnsQueryLen);

                    String domain = extractDomainName(dnsQuery);
                    byte[] dnsResp;

                    if (isAdDomain(domain)) {
                        // লোকাল Sinkhole: অ্যাড ডোমেইন হলে বাইরে না পাঠিয়ে সাথে সাথে ব্লক উত্তর তৈরি
                        dnsResp = buildBlockedDnsResponse(dnsQuery);
                    } else {
                        // এনক্রিপ্টেড DoH (AdGuard -> Mullvad) এবং শেষে UDP Fallback
                        dnsResp = resolveViaDoH(dnsQuery, "https://dns.adguard-dns.com/dns-query");
                        if (dnsResp == null) {
                            dnsResp = resolveViaDoH(dnsQuery, "https://adblock.dns.mullvad.net/dns-query");
                        }
                        if (dnsResp == null) {
                            dnsResp = resolveViaUdp(dnsQuery, dns1);
                        }
                        if (dnsResp == null && !dns1.equals(dns2)) {
                            dnsResp = resolveViaUdp(dnsQuery, dns2);
                        }
                    }

                    if (dnsResp != null && isRunning) {
                        byte[] ipResponse = buildUdpIpPacket(reqPacket, ipHeaderLen, dnsResp, dnsResp.length);
                        synchronized (out) {
                            out.write(ipResponse);
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private String extractDomainName(byte[] dnsQuery) {
        try {
            StringBuilder sb = new StringBuilder();
            int pos = 12;
            while (pos < dnsQuery.length) {
                int len = dnsQuery[pos] & 0xFF;
                if (len == 0) break;
                if ((len & 0xC0) == 0xC0) break;
                pos++;
                if (pos + len > dnsQuery.length) break;
                if (sb.length() > 0) sb.append('.');
                sb.append(new String(dnsQuery, pos, len));
                pos += len;
            }
            return sb.toString().toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return "";
        }
    }

    private boolean isAdDomain(String domain) {
        if (domain == null || domain.isEmpty()) return false;
        for (String blocked : BLOCKED_KEYWORDS) {
            if (domain.equals(blocked) || domain.endsWith("." + blocked) || domain.contains(blocked)) {
                return true;
            }
        }
        return false;
    }

    // অ্যাড ডোমেইনের জন্য জিরো-ল্যাটেন্সি NXDOMAIN ব্লক রেসপন্স তৈরি
    private byte[] buildBlockedDnsResponse(byte[] query) {
        byte[] resp = new byte[query.length];
        System.arraycopy(query, 0, resp, 0, query.length);
        // QR = 1 (Response), Recursion Available = 1, RCODE = 3 (NXDOMAIN / Non-Existent Domain)
        resp[2] = (byte) ((query[2] & 0xFF) | 0x80);
        resp[3] = (byte) 0x83;
        // Answer, Authority, Additional count = 0
        resp[6] = 0; resp[7] = 0;
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;
        return resp;
    }

    private byte[] resolveViaDoH(byte[] dnsQuery, String dohUrl) {
        try {
            URL url = new URL(dohUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/dns-message");
            conn.setRequestProperty("Accept", "application/dns-message");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(2000);
            conn.setDoOutput(true);

            try (OutputStream os = conn.getOutputStream()) {
                os.write(dnsQuery);
            }

            if (conn.getResponseCode() == 200) {
                try (InputStream is = conn.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int read = is.read(buf);
                    if (read > 0) {
                        byte[] resp = new byte[read];
                        System.arraycopy(buf, 0, resp, 0, read);
                        return resp;
                    }
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private byte[] resolveViaUdp(byte[] dnsQuery, String targetDnsIp) {
        try (DatagramSocket socket = new DatagramSocket()) {
            protect(socket);
            socket.setSoTimeout(2000);
            InetAddress upstreamDns = InetAddress.getByName(targetDnsIp);
            DatagramPacket outPacket = new DatagramPacket(dnsQuery, dnsQuery.length, upstreamDns, 53);
            socket.send(outPacket);

            byte[] respBuf = new byte[4096];
            DatagramPacket inPacket = new DatagramPacket(respBuf, respBuf.length);
            socket.receive(inPacket);

            byte[] resp = new byte[inPacket.getLength()];
            System.arraycopy(inPacket.getData(), 0, resp, 0, inPacket.getLength());
            return resp;
        } catch (Exception ignored) {}
        return null;
    }

    private byte[] buildUdpIpPacket(byte[] reqPacket, int reqIpHeaderLen, byte[] dnsResp, int dnsRespLen) {
        int udpLen = 8 + dnsRespLen;
        int totalLen = 20 + udpLen;
        ByteBuffer buf = ByteBuffer.allocate(totalLen);

        buf.put((byte) 0x45);
        buf.put((byte) 0x00);
        buf.putShort((short) totalLen);
        buf.putShort((short) 0);
        buf.putShort((short) 0x4000);
        buf.put((byte) 64);
        buf.put((byte) 17);
        buf.putShort((short) 0);
        buf.put(reqPacket, 16, 4);
        buf.put(reqPacket, 12, 4);

        byte[] arr = buf.array();
        int sum = 0;
        for (int i = 0; i < 20; i += 2) {
            sum += ((arr[i] & 0xFF) << 8) | (arr[i + 1] & 0xFF);
        }
        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        buf.putShort(10, (short) ~sum);

        buf.put(reqPacket, reqIpHeaderLen + 2, 2);
        buf.put(reqPacket, reqIpHeaderLen, 2);
        buf.putShort((short) udpLen);
        buf.putShort((short) 0);
        buf.put(dnsResp, 0, dnsRespLen);

        return buf.array();
    }

    private void stopVpn() {
        isRunning = false;
        try {
            if (executor != null) executor.shutdownNow();
            if (vpnInterface != null) {
                vpnInterface.close();
                vpnInterface = null;
            }
        } catch (Exception ignored) {}
    }

    @Override
    public void onDestroy() {
        stopVpn();
        super.onDestroy();
    }
}

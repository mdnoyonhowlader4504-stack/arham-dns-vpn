package com.arham.dnsvpn;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;

public class DnsVpnService extends VpnService {
    private ParcelFileDescriptor vpnInterface;
    private Thread vpnThread;
    private volatile boolean isRunning = false;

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
            builder.setSession("ARHAM DNS Guard");
            builder.addAddress("10.0.0.2", 32);
            builder.addDnsServer(primaryDns);
            builder.addDnsServer(secondaryDns);
            // শুধু DNS সার্ভারের ট্রাফিক VPN টানেলে নেওয়া হচ্ছে যাতে ইন্টারনেট স্লো না হয়
            builder.addRoute(primaryDns, 32);
            builder.addRoute(secondaryDns, 32);

            vpnInterface = builder.establish();
            if (vpnInterface == null) return;

            isRunning = true;
            vpnThread = new Thread(() -> runDnsForwarder(primaryDns));
            vpnThread.start();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void runDnsForwarder(String targetDnsIp) {
        FileInputStream in = new FileInputStream(vpnInterface.getFileDescriptor());
        FileOutputStream out = new FileOutputStream(vpnInterface.getFileDescriptor());
        byte[] packet = new byte[32767];

        try (DatagramSocket socket = new DatagramSocket()) {
            protect(socket); // VPN লুপ এড়াতে সকেট প্রোটেক্ট করা জরুরি
            socket.setSoTimeout(3000);
            InetAddress upstreamDns = InetAddress.getByName(targetDnsIp);

            while (isRunning) {
                int length = in.read(packet);
                if (length <= 0) continue;

                // IPv4 (version 4) এবং UDP (protocol 17) প্যাকেট ফিল্টার করা
                int ipVersion = (packet[0] >> 4) & 0xF;
                int ipHeaderLen = (packet[0] & 0xF) * 4;
                int protocol = packet[9] & 0xFF;

                if (ipVersion == 4 && protocol == 17 && length >= ipHeaderLen + 8) {
                    int destPort = ((packet[ipHeaderLen + 2] & 0xFF) << 8) | (packet[ipHeaderLen + 3] & 0xFF);
                    if (destPort == 53) {
                        int udpPayloadOffset = ipHeaderLen + 8;
                        int dnsQueryLen = length - udpPayloadOffset;
                        if (dnsQueryLen <= 0) continue;

                        byte[] dnsQuery = new byte[dnsQueryLen];
                        System.arraycopy(packet, udpPayloadOffset, dnsQuery, 0, dnsQueryLen);

                        DatagramPacket outPacket = new DatagramPacket(dnsQuery, dnsQueryLen, upstreamDns, 53);
                        socket.send(outPacket);

                        byte[] respBuf = new byte[4096];
                        DatagramPacket inPacket = new DatagramPacket(respBuf, respBuf.length);
                        socket.receive(inPacket);

                        byte[] ipResponse = buildUdpIpPacket(packet, ipHeaderLen, inPacket.getData(), inPacket.getLength());
                        synchronized (out) {
                            out.write(ipResponse);
                        }
                    }
                }
            }
        } catch (Exception e) {
            if (isRunning) e.printStackTrace();
        }
    }

    private byte[] buildUdpIpPacket(byte[] reqPacket, int reqIpHeaderLen, byte[] dnsResp, int dnsRespLen) {
        int udpLen = 8 + dnsRespLen;
        int totalLen = 20 + udpLen;
        ByteBuffer buf = ByteBuffer.allocate(totalLen);

        // IPv4 Header তৈরি (Source ও Destination IP অদলবদল করে)
        buf.put((byte) 0x45);
        buf.put((byte) 0x00);
        buf.putShort((short) totalLen);
        buf.putShort((short) 0);
        buf.putShort((short) 0x4000);
        buf.put((byte) 64);
        buf.put((byte) 17); // UDP
        buf.putShort((short) 0); // Checksum placeholder
        buf.put(reqPacket, 16, 4); // Original Dest IP -> New Src IP
        buf.put(reqPacket, 12, 4); // Original Src IP -> New Dest IP

        // IP Header Checksum গণনা
        byte[] arr = buf.array();
        int sum = 0;
        for (int i = 0; i < 20; i += 2) {
            sum += ((arr[i] & 0xFF) << 8) | (arr[i + 1] & 0xFF);
        }
        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        short checksum = (short) ~sum;
        buf.putShort(10, checksum);

        // UDP Header তৈরি (Source Port 53, Destination Port = Client Port)
        buf.put(reqPacket, reqIpHeaderLen + 2, 2); // Src Port (53)
        buf.put(reqPacket, reqIpHeaderLen, 2);     // Dest Port
        buf.putShort((short) udpLen);
        buf.putShort((short) 0); // UDP Checksum (IPv4-এ 0 বৈধ)
        buf.put(dnsResp, 0, dnsRespLen);

        return buf.array();
    }

    private void stopVpn() {
        isRunning = false;
        try {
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

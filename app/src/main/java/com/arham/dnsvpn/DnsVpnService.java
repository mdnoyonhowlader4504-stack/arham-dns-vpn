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

public class DnsVpnService extends VpnService implements Runnable {
    private ParcelFileDescriptor vpnInterface = null;
    private Thread thread = null;
    private String primaryDns = "94.140.14.14";
    private String secondaryDns = "94.140.15.15";
    private volatile boolean running = false;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && "STOP".equals(intent.getAction())) {
            stopVpn();
            return START_NOT_STICKY;
        }
        if (intent != null) {
            primaryDns = intent.getStringExtra("PRIMARY_DNS");
            secondaryDns = intent.getStringExtra("SECONDARY_DNS");
        }
        if (thread != null) thread.interrupt();
        thread = new Thread(this, "DnsVpnThread");
        thread.start();
        return START_STICKY;
    }

    @Override
    public void run() {
        try {
            Builder builder = new Builder();
            builder.setSession("ARHAM DNS Guard")
                   .addAddress("10.0.0.2", 32)
                   .addDnsServer(primaryDns)
                   .addDnsServer(secondaryDns)
                   .addRoute(primaryDns, 32)
                   .addRoute(secondaryDns, 32)
                   .setBlocking(true);

            vpnInterface = builder.establish();
            if (vpnInterface == null) return;

            running = true;
            FileInputStream in = new FileInputStream(vpnInterface.getFileDescriptor());
            FileOutputStream out = new FileOutputStream(vpnInterface.getFileDescriptor());
            ByteBuffer packet = ByteBuffer.allocate(32767);

            while (running && !Thread.interrupted()) {
                int length = in.read(packet.array());
                if (length > 0) {
                    packet.limit(length);
                    forwardDnsPacket(packet, length, out);
                    packet.clear();
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        } finally {
            stopVpn();
        }
    }

    private void forwardDnsPacket(ByteBuffer packet, int length, FileOutputStream out) {
        try {
            byte[] data = packet.array();
            int ihl = (data[0] & 0x0F) * 4;
            int protocol = data[9] & 0xFF;
            if (protocol != 17 || length < ihl + 8) return; // UDP only

            int destPort = ((data[ihl + 2] & 0xFF) << 8) | (data[ihl + 3] & 0xFF);
            if (destPort != 53) return; // DNS port 53

            int udpLen = ((data[ihl + 4] & 0xFF) << 8) | (data[ihl + 5] & 0xFF);
            int payloadLen = udpLen - 8;
            if (payloadLen <= 0) return;

            byte[] dnsQuery = new byte[payloadLen];
            System.arraycopy(data, ihl + 8, dnsQuery, 0, payloadLen);

            DatagramSocket socket = new DatagramSocket();
            protect(socket);
            socket.setSoTimeout(3000);

            InetAddress dnsAddr = InetAddress.getByName(primaryDns);
            DatagramPacket outPacket = new DatagramPacket(dnsQuery, dnsQuery.length, dnsAddr, 53);
            socket.send(outPacket);

            byte[] respBuf = new byte[1024];
            DatagramPacket inPacket = new DatagramPacket(respBuf, respBuf.length);
            socket.receive(inPacket);
            socket.close();

            int respLen = inPacket.getLength();
            int totalLen = ihl + 8 + respLen;
            byte[] respIp = new byte[totalLen];

            // Swap IPv4 src & dst
            System.arraycopy(data, 0, respIp, 0, ihl);
            respIp[2] = (byte) ((totalLen >> 8) & 0xFF);
            respIp[3] = (byte) (totalLen & 0xFF);
            System.arraycopy(data, 16, respIp, 12, 4);
            System.arraycopy(data, 12, respIp, 16, 4);
            respIp[10] = 0; respIp[11] = 0;
            int ipSum = checksum(respIp, 0, ihl);
            respIp[10] = (byte) ((ipSum >> 8) & 0xFF);
            respIp[11] = (byte) (ipSum & 0xFF);

            // Swap UDP src & dst ports
            respIp[ihl] = data[ihl + 2];
            respIp[ihl + 1] = data[ihl + 3];
            respIp[ihl + 2] = data[ihl];
            respIp[ihl + 3] = data[ihl + 1];
            int newUdpLen = 8 + respLen;
            respIp[ihl + 4] = (byte) ((newUdpLen >> 8) & 0xFF);
            respIp[ihl + 5] = (byte) (newUdpLen & 0xFF);
            respIp[ihl + 6] = 0; respIp[ihl + 7] = 0;

            System.arraycopy(respBuf, 0, respIp, ihl + 8, respLen);
            out.write(respIp, 0, totalLen);
        } catch (Exception ignored) {}
    }

    private int checksum(byte[] buf, int offset, int len) {
        int sum = 0;
        for (int i = offset; i < offset + len; i += 2) {
            int word = ((buf[i] & 0xFF) << 8) | ((i + 1 < offset + len) ? (buf[i + 1] & 0xFF) : 0);
            sum += word;
            if ((sum & 0xFFFF0000) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return ~sum & 0xFFFF;
    }

    private void stopVpn() {
        running = false;
        try {
            if (vpnInterface != null) {
                vpnInterface.close();
                vpnInterface = null;
            }
        } catch (Exception ignored) {}
        stopSelf();
    }

    @Override
    public void onDestroy() {
        stopVpn();
        super.onDestroy();
    }
}

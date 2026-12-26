package com.mrdns.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.mrdns.vpn.mrdns.MrDnsConfig
import com.mrdns.vpn.mrdns.MrDnsConfigStore
import com.mrdns.vpn.mrdns.MrDnsLogger
import com.mrdns.vpn.mrdns.MrDnsManager
import com.mrdns.vpn.mrdns.MrDnsStage
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import kotlin.concurrent.thread

class DnsVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.mrdns.vpn.START"
        const val ACTION_STOP = "com.mrdns.vpn.STOP"
        // New: which protocol to run, and (for MR DNS) which saved config to use.
        const val EXTRA_PROTOCOL = "protocol"
        const val EXTRA_CONFIG_NAME = "config_name"
        const val PROTOCOL_LEGACY_DNS_FORWARD = "legacy_dns_forward"
        const val PROTOCOL_MR_DNS_TUNNEL = "mr_dns_tunnel"

        private const val CHANNEL = "dns_vpn_status"
        private const val UPSTREAM = "105.73.34.105"
        private const val DNS_PORT = 53
        private const val VIRTUAL_DNS = "10.10.0.1"
        @Volatile var running = false
        @Volatile var activeProtocol: String = PROTOCOL_LEGACY_DNS_FORWARD
    }

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var working = false
    private var protocol: String = PROTOCOL_LEGACY_DNS_FORWARD
    private var mrDnsConfig: MrDnsConfig? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopVpn()
            ACTION_START -> {
                protocol = intent.getStringExtra(EXTRA_PROTOCOL) ?: PROTOCOL_LEGACY_DNS_FORWARD
                if (protocol == PROTOCOL_MR_DNS_TUNNEL) {
                    val configName = intent.getStringExtra(EXTRA_CONFIG_NAME)
                    mrDnsConfig = MrDnsConfigStore.list(this).find { it.name == configName }
                        ?: MrDnsConfigStore.lastSelected(this)
                    if (mrDnsConfig == null || mrDnsConfig?.isValid() != true) {
                        MrDnsLogger.log(MrDnsStage.ERROR, "no valid MR DNS config selected", isError = true)
                        stopSelf()
                        return START_NOT_STICKY
                    }
                }
                activeProtocol = protocol
                startForeground(1, buildNotification())
                if (!working) startVpn()
            }
        }
        return START_NOT_STICKY
    }

    private fun startVpn() {
        try {
            val builder = Builder().setSession(if (protocol == PROTOCOL_MR_DNS_TUNNEL) "MR DNS Tunnel" else "DNS VPN")
            if (protocol == PROTOCOL_MR_DNS_TUNNEL) {
                val cfg = mrDnsConfig!!
                builder.setMtu(cfg.mtu)
                    .addAddress("10.11.0.2", 32)
                    .addDnsServer("1.1.1.1") // reachable once traffic is routed through the VPS, not used by the tunnel setup itself
                    .addRoute("0.0.0.0", 0)  // route ALL device traffic through the tunnel, per requirement #2/#6
            } else {
                builder.setMtu(1500)
                    .addAddress("10.10.0.2", 32)
                    .addDnsServer(VIRTUAL_DNS)
                    .addRoute(VIRTUAL_DNS, 32)
            }
            tun = builder.establish() ?: throw IllegalStateException("Could not establish VPN")
            working = true
            running = true
            if (protocol == PROTOCOL_MR_DNS_TUNNEL) {
                val fd = tun!!.fileDescriptor
                MrDnsManager.connect(
                    config = mrDnsConfig!!,
                    tunInput = FileInputStream(fd),
                    tunOutput = FileOutputStream(fd),
                    protectUdp = { socket -> protect(socket) },
                    protectTcp = { socket -> protect(socket) }
                )
            } else {
                thread(name = "dns-vpn-tun") { packetLoop() }
            }
        } catch (e: Exception) {
            MrDnsLogger.log(MrDnsStage.ERROR, "startVpn failed: ${e.message}", isError = true)
            working = false
            running = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun packetLoop() {
        val fd = tun ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(32767)
        while (working) {
            try {
                val length = input.read(buffer)
                if (length <= 0) continue
                val response = handleIpv4UdpDns(buffer, length) ?: continue
                synchronized(output) { output.write(response) }
            } catch (_: Exception) {
                if (working) Thread.sleep(20)
            }
        }
    }

    private fun handleIpv4UdpDns(packet: ByteArray, length: Int): ByteArray? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0xF
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8 || packet[9].toInt() != 17) return null
        val udpSourcePort = u16(packet, ihl)
        val udpDestPort = u16(packet, ihl + 2)
        if (udpDestPort != DNS_PORT) return null
        val udpLen = u16(packet, ihl + 4)
        if (udpLen < 8 || ihl + udpLen > length) return null
        val query = packet.copyOfRange(ihl + 8, ihl + udpLen)
        if (query.size < 12) return null

        val answer = queryUpstream(query) ?: makeServfail(query)
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        return buildIpv4Udp(srcIp = dstIp, dstIp = srcIp,
            srcPort = DNS_PORT, dstPort = udpSourcePort, payload = answer)
    }

    private fun queryUpstream(query: ByteArray): ByteArray? {
        try {
            DatagramSocket().use { socket ->
                if (!protect(socket)) return null
                socket.soTimeout = 4000
                val address = InetAddress.getByName(UPSTREAM)
                socket.send(DatagramPacket(query, query.size, address, DNS_PORT))
                val data = ByteArray(4096)
                val response = DatagramPacket(data, data.size)
                socket.receive(response)
                val result = data.copyOf(response.length)
                // If the resolver marks a UDP answer truncated, retry the same DNS message over TCP.
                if (result.size >= 4 && (result[2].toInt() and 0x02) != 0) {
                    return queryTcp(query) ?: result
                }
                return result
            }
        } catch (_: Exception) {
            return queryTcp(query)
        }
    }

    private fun queryTcp(query: ByteArray): ByteArray? {
        return try {
            Socket().use { socket ->
                if (!protect(socket)) return null
                socket.connect(java.net.InetSocketAddress(UPSTREAM, DNS_PORT), 4000)
                socket.soTimeout = 4000
                val out = socket.getOutputStream()
                out.write((query.size ushr 8) and 0xff)
                out.write(query.size and 0xff)
                out.write(query)
                out.flush()
                val input = socket.getInputStream()
                val hi = input.read()
                val lo = input.read()
                if (hi < 0 || lo < 0) return null
                val size = (hi shl 8) or lo
                if (size < 12 || size > 4096) return null
                val response = ByteArray(size)
                var offset = 0
                while (offset < size) {
                    val n = input.read(response, offset, size - offset)
                    if (n < 0) return null
                    offset += n
                }
                response
            }
        } catch (_: Exception) { null }
    }

    private fun makeServfail(query: ByteArray): ByteArray {
        val out = query.copyOf()
        out[2] = ((out[2].toInt() or 0x80) and 0xff).toByte() // QR
        out[3] = ((out[3].toInt() or 0x80 or 0x02) and 0xff).toByte() // RA + SERVFAIL
        if (out.size >= 8) {
            out[6] = 0; out[7] = 0
            out[8] = 0; out[9] = 0
            out[10] = 0; out[11] = 0
        }
        return out
    }

    private fun buildIpv4Udp(srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val total = 20 + udpLen
        val out = ByteArray(total)
        out[0] = 0x45
        out[1] = 0
        put16(out, 2, total)
        put16(out, 4, 0)
        put16(out, 6, 0x4000)
        out[8] = 64
        out[9] = 17
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, srcPort)
        put16(out, 22, dstPort)
        put16(out, 24, udpLen)
        out[26] = 0; out[27] = 0
        System.arraycopy(payload, 0, out, 28, payload.size)
        val udpChecksum = udpChecksum(srcIp, dstIp, out, 20, udpLen)
        put16(out, 26, if (udpChecksum == 0) 0xffff else udpChecksum)
        return out
    }

    private fun udpChecksum(src: ByteArray, dst: ByteArray, p: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var a = 0
        while (a + 1 < src.size) {
            sum += ((src[a].toInt() and 0xff) shl 8) or (src[a + 1].toInt() and 0xff)
            a += 2
        }
        a = 0
        while (a + 1 < dst.size) {
            sum += ((dst[a].toInt() and 0xff) shl 8) or (dst[a + 1].toInt() and 0xff)
            a += 2
        }
        sum += 17
        sum += len
        var i = off
        while (i + 1 < off + len) {
            sum += ((p[i].toInt() and 0xff) shl 8) or (p[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < off + len) sum += (p[i].toInt() and 0xff) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + length) {
            sum += ((data[i].toInt() and 0xff) shl 8) or (data[i + 1].toInt() and 0xff)
            i += 2
        }
        while (sum ushr 16 != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xff) shl 8) or (b[i+1].toInt() and 0xff)
    private fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v ushr 8).toByte(); b[i+1] = v.toByte()
    }

    private fun stopVpn() {
        working = false
        running = false
        if (protocol == PROTOCOL_MR_DNS_TUNNEL) {
            MrDnsManager.disconnect()
        }
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun buildNotification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "DNS VPN", NotificationManager.IMPORTANCE_LOW))
        }
        val pending = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val title = if (protocol == PROTOCOL_MR_DNS_TUNNEL) "MR DNS Tunnel" else "DNS VPN"
        val text = if (protocol == PROTOCOL_MR_DNS_TUNNEL) "MR DNS Tunnel is connecting/running" else "DNS forwarding service is running"
        return if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL)
                .setContentTitle(title)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done)
                .setContentIntent(pending)
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle(title).setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done).setOngoing(true).build()
        }
    }

    override fun onDestroy() {
        working = false
        running = false
        if (protocol == PROTOCOL_MR_DNS_TUNNEL) {
            MrDnsManager.disconnect()
        }
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        super.onDestroy()
    }
}

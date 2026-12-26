package com.mrdns.vpn.mrdns

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ThreadLocalRandom

/**
 * Raw DNS query/response transport for MR DNS Tunnel. This does NOT know about sessions or crypto --
 * it only knows how to send "ask for TXT record of this hostname" and get back the raw bytes carried
 * in the TXT answer (or null/throw on failure). MrDnsTunnel builds on top of this.
 *
 * `protectSocket` must be the VpnService.protect() call so these sockets bypass the TUN routing
 * (otherwise the DNS queries themselves would get captured by the VPN and loop forever).
 */
class MrDnsClient(
    private val config: MrDnsConfig,
    private val protectSocket: (java.net.DatagramSocket) -> Boolean,
    private val protectTcp: (java.net.Socket) -> Boolean
) {
    class DnsFailure(val reason: MrDnsFailure, message: String) : IOException(message)

    private val serverAddress: InetAddress by lazy { InetAddress.getByName(config.serverIp) }

    /** Sends one DNS TXT query for [queryName] and returns the raw bytes carried in the TXT answer. */
    @Throws(DnsFailure::class)
    fun query(queryName: String): ByteArray {
        var lastError: Exception? = null
        repeat(config.retryCount) { attempt ->
            try {
                return when (config.connectionMode) {
                    "tcp" -> queryTcp(queryName)
                    "udp_tcp" -> try {
                        queryUdp(queryName)
                    } catch (_: SocketTimeoutException) {
                        queryTcp(queryName)
                    }
                    else -> queryUdp(queryName)
                }
            } catch (e: SocketTimeoutException) {
                lastError = e
            } catch (e: DnsFailure) {
                throw e
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw DnsFailure(
            MrDnsFailure.DNS_RESOLUTION_FAILURE,
            "no reply after ${config.retryCount} attempt(s): ${lastError?.message}"
        )
    }

    private fun queryUdp(queryName: String): ByteArray {
        DatagramSocket().use { socket ->
            if (!protectSocket(socket)) {
                throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "VpnService.protect() failed on UDP socket")
            }
            socket.soTimeout = config.queryTimeoutMs
            val id = ThreadLocalRandom.current().nextInt(0, 0xFFFF)
            val packet = MrDnsWire.buildQuery(id, queryName)
            try {
                socket.send(DatagramPacket(packet, packet.size, serverAddress, config.serverPort))
            } catch (e: IOException) {
                throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "send() failed: ${e.message}")
            }
            val buf = ByteArray(4096)
            val resp = DatagramPacket(buf, buf.size)
            socket.receive(resp) // throws SocketTimeoutException on timeout, handled by caller
            return MrDnsWire.parseTxtAnswer(buf, resp.length, id)
        }
    }

    private fun queryTcp(queryName: String): ByteArray {
        Socket().use { socket ->
            if (!protectTcp(socket)) {
                throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "VpnService.protect() failed on TCP socket")
            }
            try {
                socket.connect(InetSocketAddress(serverAddress, config.serverPort), config.queryTimeoutMs)
            } catch (e: IOException) {
                throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "connect() failed: ${e.message}")
            }
            socket.soTimeout = config.queryTimeoutMs
            val id = ThreadLocalRandom.current().nextInt(0, 0xFFFF)
            val packet = MrDnsWire.buildQuery(id, queryName)
            val out = socket.getOutputStream()
            out.write((packet.size shr 8) and 0xFF)
            out.write(packet.size and 0xFF)
            out.write(packet)
            out.flush()
            val input = socket.getInputStream()
            val hi = input.read(); val lo = input.read()
            if (hi < 0 || lo < 0) throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "TCP/53 closed before reply length")
            val size = (hi shl 8) or lo
            if (size < 12 || size > 8192) throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "implausible TCP reply size $size")
            val buf = ByteArray(size)
            var off = 0
            while (off < size) {
                val n = input.read(buf, off, size - off)
                if (n < 0) throw DnsFailure(MrDnsFailure.VPS_UNREACHABLE, "TCP/53 truncated reply")
                off += n
            }
            return MrDnsWire.parseTxtAnswer(buf, size, id)
        }
    }

    /** Plain "does any DNS answer come back at all" check, independent of our protocol/session. */
    fun testDns(): Boolean = try {
        query("ping.${config.domain}")
        true
    } catch (_: Exception) {
        // Even an authoritative NXDOMAIN/format-error reply proves the server answers on 53 --
        // MrDnsWire.parseTxtAnswer throws on empty TXT, so fall back to a raw-reachability probe.
        try {
            DatagramSocket().use { socket ->
                protectSocket(socket)
                socket.soTimeout = config.queryTimeoutMs
                val id = ThreadLocalRandom.current().nextInt(0, 0xFFFF)
                val packet = MrDnsWire.buildQuery(id, "ping.${config.domain}")
                socket.send(DatagramPacket(packet, packet.size, serverAddress, config.serverPort))
                val buf = ByteArray(512)
                socket.receive(DatagramPacket(buf, buf.size))
                true
            }
        } catch (_: Exception) {
            false
        }
    }
}

/** Minimal raw DNS message encode/decode -- only what MR DNS needs (one TXT question, TXT answers). */
object MrDnsWire {
    fun buildQuery(id: Int, name: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        fun u16(v: Int) { out.write((v shr 8) and 0xFF); out.write(v and 0xFF) }
        u16(id)
        u16(0x0100) // standard query, recursion desired
        u16(1); u16(0); u16(0); u16(1) // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=1 (EDNS0 OPT)
        name.split(".").filter { it.isNotEmpty() }.forEach { label ->
            out.write(label.length and 0x3F)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0) // root label
        u16(16); u16(1) // QTYPE=TXT, QCLASS=IN
        // EDNS0 OPT RR in additional section, advertising a 4096-byte UDP payload for bigger TXT answers.
        out.write(0) // root name
        u16(41) // TYPE=OPT
        u16(4096) // "CLASS" field holds requested UDP payload size for OPT
        out.write(0); out.write(0); out.write(0); out.write(0) // TTL (extended RCODE/flags) = 0
        u16(0) // RDLENGTH = 0
        return out.toByteArray()
    }

    /** Returns the concatenated raw bytes of every TXT answer record whose question ID matches. */
    fun parseTxtAnswer(buf: ByteArray, len: Int, expectedId: Int): ByteArray {
        if (len < 12) throw MrDnsClient.DnsFailure(MrDnsFailure.DNS_RESOLUTION_FAILURE, "reply too short")
        val id = u16(buf, 0)
        if (id != expectedId) throw MrDnsClient.DnsFailure(MrDnsFailure.DNS_RESOLUTION_FAILURE, "DNS id mismatch (spoofed/stale reply?)")
        val flags = u16(buf, 2)
        val rcode = flags and 0x0F
        val ancount = u16(buf, 6)
        val qdcount = u16(buf, 4)
        var pos = 12
        repeat(qdcount) { pos = skipName(buf, pos) + 4 }
        if (rcode != 0) {
            throw MrDnsClient.DnsFailure(
                MrDnsFailure.DOMAIN_DELEGATION_FAILURE,
                "server replied RCODE=$rcode (check NS delegation for the tunnel domain)"
            )
        }
        if (ancount == 0) throw MrDnsClient.DnsFailure(MrDnsFailure.PACKET_FORWARDING_FAILURE, "no answer records")
        val out = java.io.ByteArrayOutputStream()
        repeat(ancount) {
            pos = skipName(buf, pos)
            val type = u16(buf, pos); pos += 2
            pos += 2 // class
            pos += 4 // ttl
            val rdlen = u16(buf, pos); pos += 2
            if (type == 16) { // TXT
                var end = pos + rdlen
                var p = pos
                while (p < end) {
                    val strLen = buf[p].toInt() and 0xFF
                    p += 1
                    if (p + strLen > buf.size) break
                    out.write(buf, p, strLen)
                    p += strLen
                }
            }
            pos += rdlen
        }
        val result = out.toByteArray()
        if (result.isEmpty()) throw MrDnsClient.DnsFailure(MrDnsFailure.PACKET_FORWARDING_FAILURE, "TXT answer carried no data")
        return result
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    private fun skipName(b: ByteArray, start: Int): Int {
        var pos = start
        while (pos < b.size) {
            val len = b[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) return pos + 2 // compression pointer
            pos += 1 + len
        }
        return pos
    }
}

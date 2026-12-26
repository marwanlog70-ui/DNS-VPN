package com.mrdns.vpn.mrdns

import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

enum class MrDnsConnState { IDLE, CONNECTING, CONNECTED, RECONNECTING, DISCONNECTED, ERROR }

/**
 * Owns one MR DNS Tunnel session: handshake (auth + key derivation), then two loops --
 * upstream (TUN -> fragmented+encrypted DNS queries) and downstream (poll queries -> decrypted
 * IP packets written back to TUN). Runs on caller-provided threads; thread-safe stop().
 */
class MrDnsTunnel(
    private val config: MrDnsConfig,
    private val protectUdp: (java.net.DatagramSocket) -> Boolean,
    private val protectTcp: (java.net.Socket) -> Boolean
) {
    @Volatile var state: MrDnsConnState = MrDnsConnState.IDLE
        private set

    private val running = AtomicBoolean(false)
    private val client = MrDnsClient(config, protectUdp, protectTcp)

    private var sessionId: String = "new"
    private lateinit var sessionKey: ByteArray
    private lateinit var sessionSalt: ByteArray

    private val upSeq = AtomicInteger(0)
    private val reassembly = ConcurrentHashMap<Int, Array<ByteArray?>>()

    /** Runs the full handshake only (used by "Test Tunnel" in the UI, no TUN involved). */
    fun testHandshake(): Boolean {
        return try {
            doHandshake()
            MrDnsLogger.log(MrDnsStage.INTERNET_OK, "handshake test ok, session=$sessionId (no traffic routed, TUN not attached)")
            true
        } catch (e: MrDnsClient.DnsFailure) {
            MrDnsLogger.error(MrDnsStage.ERROR, e.reason, config.serverIp, config.serverPort)
            false
        } catch (e: Exception) {
            MrDnsLogger.log(MrDnsStage.ERROR, e.message ?: e.toString(), isError = true)
            false
        }
    }

    /**
     * Main blocking loop: establishes the session, then pumps packets between the TUN fd and the
     * DNS tunnel until stop() is called or an unrecoverable error occurs. Intended to run inside
     * the VpnService's own background thread.
     */
    fun run(tunInput: FileInputStream, tunOutput: FileOutputStream) {
        running.set(true)
        var backoffMs = 1000L
        while (running.get()) {
            try {
                state = MrDnsConnState.CONNECTING
                doHandshake()
                state = MrDnsConnState.CONNECTED
                backoffMs = 1000L
                MrDnsLogger.log(MrDnsStage.TUN_READY, "session=$sessionId mtu=${config.mtu}")
                pumpUntilError(tunInput, tunOutput)
            } catch (e: MrDnsClient.DnsFailure) {
                MrDnsLogger.error(MrDnsStage.ERROR, e.reason, config.serverIp, config.serverPort)
            } catch (e: Exception) {
                MrDnsLogger.log(MrDnsStage.ERROR, e.message ?: e.toString(), isError = true)
            }
            if (!running.get()) break
            state = MrDnsConnState.RECONNECTING
            MrDnsLogger.log(MrDnsStage.RECONNECTING, "retrying in ${backoffMs}ms")
            try { Thread.sleep(backoffMs) } catch (_: InterruptedException) { break }
            backoffMs = (backoffMs * 2).coerceAtMost(30_000L)
        }
        state = MrDnsConnState.DISCONNECTED
        MrDnsLogger.log(MrDnsStage.DISCONNECTED)
    }

    fun stop() {
        running.set(false)
    }

    // ---- Handshake ----

    private fun doHandshake() {
        MrDnsLogger.log(MrDnsStage.INIT)
        if (!client.testDns()) {
            throw MrDnsClient.DnsFailure(
                MrDnsFailure.DNS_RESOLUTION_FAILURE,
                "no reply from ${config.serverIp}:${config.serverPort}"
            )
        }
        MrDnsLogger.log(MrDnsStage.TEST_DNS, "ok")

        MrDnsLogger.log(MrDnsStage.CONNECTING, "${config.serverIp}:${config.serverPort}")
        MrDnsLogger.log(MrDnsStage.AUTH)
        val clientNonce = MrDnsProtocol.randomBytes(8)
        val authTag = MrDnsProtocol.helloAuthTag(config.secret, clientNonce)
        val payload = clientNonce + authTag // 8 + 32 bytes
        val b32 = MrDnsProtocol.base32Encode(payload)
        val name = "${MrDnsProtocol.TYPE_HELLO}.${MrDnsProtocol.chunkIntoLabels(b32)}.new.t.${config.domain}"

        val reply = try {
            client.query(name)
        } catch (e: MrDnsClient.DnsFailure) {
            throw e
        }
        // Expected reply: [8 bytes sid ascii][8 bytes server nonce][1 byte ok-flag]
        if (reply.size < 17 || reply[16].toInt() != 1) {
            throw MrDnsClient.DnsFailure(MrDnsFailure.AUTH_FAILURE, "server rejected the secret")
        }
        sessionId = String(reply.copyOfRange(0, 8), Charsets.US_ASCII)
        val serverNonce = reply.copyOfRange(8, 16)
        sessionKey = MrDnsProtocol.deriveSessionKey(config.secret, clientNonce, serverNonce)
        sessionSalt = MrDnsProtocol.sha256(clientNonce, serverNonce)

        if (sessionId.any { !it.isLetterOrDigit() }) {
            throw MrDnsClient.DnsFailure(MrDnsFailure.TUNNEL_NEGOTIATION_FAILURE, "server returned an invalid session id")
        }
        MrDnsLogger.log(MrDnsStage.TUNNEL, "session=$sessionId")
    }

    // ---- Steady-state pump: TUN <-> DNS tunnel ----

    private fun pumpUntilError(tunInput: FileInputStream, tunOutput: FileOutputStream) {
        val outQueue = LinkedBlockingQueue<ByteArray>(256)
        val readerThread = Thread({
            val buf = ByteArray(config.mtu + 64)
            while (running.get() && state == MrDnsConnState.CONNECTED) {
                try {
                    val n = tunInput.read(buf)
                    if (n > 0) outQueue.offer(buf.copyOf(n), 200, TimeUnit.MILLISECONDS)
                } catch (_: Exception) {
                    if (running.get()) Thread.sleep(20)
                }
            }
        }, "mrdns-tun-reader")
        readerThread.isDaemon = true
        readerThread.start()

        var firstRoundTripLogged = false
        var idlePollCount = 0

        try {
            while (running.get()) {
                val outgoing = outQueue.poll(50, TimeUnit.MILLISECONDS)
                if (outgoing != null) {
                    sendUpstream(outgoing)
                    idlePollCount = 0
                } else {
                    idlePollCount++
                }
                // Poll for downstream data: every loop if we just sent something (low latency),
                // otherwise throttle slightly while fully idle to avoid hammering the server.
                if (outgoing != null || idlePollCount % 4 == 0) {
                    val packets = pollDownstream()
                    for (p in packets) {
                        tunOutput.write(p)
                        if (!firstRoundTripLogged) {
                            firstRoundTripLogged = true
                            MrDnsLogger.log(MrDnsStage.INTERNET_OK, "first downstream packet received (${p.size} bytes)")
                        }
                    }
                } else {
                    sendKeepaliveIfDue()
                }
            }
        } finally {
            readerThread.interrupt()
        }
    }

    private var lastKeepalive = 0L
    private fun sendKeepaliveIfDue() {
        val now = System.currentTimeMillis()
        if (now - lastKeepalive < 10_000) return
        lastKeepalive = now
        try {
            val name = "${MrDnsProtocol.TYPE_KEEPALIVE}.0.$sessionId.t.${config.domain}"
            client.query(name)
        } catch (e: MrDnsClient.DnsFailure) {
            throw e // let the outer loop decide to reconnect
        }
    }

    private fun sendUpstream(ipPacket: ByteArray) {
        val seq = upSeq.incrementAndGet() and 0xFFFF
        val chunks = ipPacket.toList().chunked(MrDnsProtocol.MAX_QUERY_PAYLOAD_BYTES)
        val total = chunks.size.coerceAtMost(255)
        chunks.forEachIndexed { idx, chunkList ->
            val chunk = chunkList.toByteArray()
            val iv = MrDnsProtocol.ivFor(sessionSalt, seq, idx)
            val cipher = MrDnsProtocol.aesGcmEncrypt(sessionKey, iv, chunk)
            val header = MrDnsProtocol.buildHeader(seq, idx, total, morePending = false)
            val frame = header + cipher
            val b32 = MrDnsProtocol.base32Encode(frame)
            val name = "${MrDnsProtocol.TYPE_DATA}.${MrDnsProtocol.chunkIntoLabels(b32)}.$sessionId.t.${config.domain}"
            try {
                client.query(name) // ack-only reply, content not needed here
            } catch (e: MrDnsClient.DnsFailure) {
                throw e
            }
        }
    }

    /** Asks the server for queued outgoing (VPS -> device) data and returns any fully-reassembled IP packets. */
    private fun pollDownstream(): List<ByteArray> {
        val result = ArrayList<ByteArray>()
        var more = true
        var guard = 0
        while (more && guard < 16) {
            guard++
            val name = "${MrDnsProtocol.TYPE_POLL}.0.$sessionId.t.${config.domain}"
            val reply = try {
                client.query(name)
            } catch (e: MrDnsClient.DnsFailure) {
                throw e
            }
            if (reply.size <= MrDnsProtocol.HEADER_LEN) { more = false; break } // empty = nothing queued
            val header = MrDnsProtocol.parseHeader(reply)
            val cipher = reply.copyOfRange(MrDnsProtocol.HEADER_LEN, reply.size)
            val iv = MrDnsProtocol.ivFor(sessionSalt, header.seq, header.fragIndex)
            val plain = try {
                MrDnsProtocol.aesGcmDecrypt(sessionKey, iv, cipher)
            } catch (e: Exception) {
                throw MrDnsClient.DnsFailure(MrDnsFailure.PACKET_FORWARDING_FAILURE, "decrypt failed (bad key/replay?): ${e.message}")
            }
            val slots = reassembly.getOrPut(header.seq) { arrayOfNulls(header.fragTotal) }
            if (header.fragIndex < slots.size) slots[header.fragIndex] = plain
            if (slots.all { it != null }) {
                reassembly.remove(header.seq)
                val full = java.io.ByteArrayOutputStream()
                slots.forEach { full.write(it!!) }
                result.add(full.toByteArray())
            }
            more = header.morePending
        }
        return result
    }
}

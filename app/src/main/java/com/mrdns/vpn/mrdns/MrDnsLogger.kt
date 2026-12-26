package com.mrdns.vpn.mrdns

import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

/** The exact connection stages requested, used as log tags so the UI/log file always shows them verbatim. */
object MrDnsStage {
    const val INIT = "[MR-DNS] Initializing"
    const val TEST_DNS = "[MR-DNS] Testing DNS"
    const val CONNECTING = "[MR-DNS] Connecting to VPS"
    const val AUTH = "[MR-DNS] Authenticating"
    const val TUNNEL = "[MR-DNS] Establishing Tunnel"
    const val TUN_READY = "[MR-DNS] VPN Interface Ready"
    const val INTERNET_OK = "[MR-DNS] Internet Connected"
    const val RECONNECTING = "[MR-DNS] Reconnecting"
    const val DISCONNECTED = "[MR-DNS] Disconnected"
    const val ERROR = "[MR-DNS] Error"
}

/** Distinguishes *why* a connection attempt failed, for diagnostics (requirement: don't just say "failed"). */
enum class MrDnsFailure(val label: String) {
    DNS_RESOLUTION_FAILURE("DNS resolution failure (no reply at all from %s:%d)"),
    DOMAIN_DELEGATION_FAILURE("Domain delegation failure (reply received but not authoritative for the tunnel domain — check NS records)"),
    VPS_UNREACHABLE("VPS unreachable (socket/connect error to %s:%d)"),
    AUTH_FAILURE("Authentication failure (server rejected the secret / HMAC mismatch)"),
    TUNNEL_NEGOTIATION_FAILURE("Tunnel negotiation failure (no valid session id / key handshake did not complete)"),
    PACKET_FORWARDING_FAILURE("Packet forwarding failure (fragments sent but reassembly on the other side failed or timed out)"),
    INTERNET_CONNECTIVITY_FAILURE("Internet connectivity failure (tunnel + TUN are up, but no response for real traffic through the VPS)")
}

data class MrDnsLogEntry(val timeMs: Long, val stage: String, val detail: String, val isError: Boolean)

/**
 * Thread-safe ring buffer of log entries, read by LogActivity and appended to by MrDnsManager/Tunnel/Client.
 * Kept in-memory only (matches this project's existing logging approach); call dump() to export as text.
 */
object MrDnsLogger {
    private const val MAX_ENTRIES = 500
    private val buffer = ArrayDeque<MrDnsLogEntry>()
    private val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    @Volatile var onUpdate: (() -> Unit)? = null

    @Synchronized
    fun log(stage: String, detail: String = "", isError: Boolean = false) {
        if (buffer.size >= MAX_ENTRIES) buffer.pollFirst()
        buffer.addLast(MrDnsLogEntry(System.currentTimeMillis(), stage, detail, isError))
        onUpdate?.invoke()
    }

    fun error(stage: String, failure: MrDnsFailure, vararg args: Any) {
        val detail = try {
            String.format(failure.label, *args)
        } catch (_: Exception) {
            failure.label
        }
        log(stage, detail, isError = true)
    }

    @Synchronized
    fun snapshot(): List<MrDnsLogEntry> = buffer.toList()

    @Synchronized
    fun clear() {
        buffer.clear()
        onUpdate?.invoke()
    }

    fun dump(): String = snapshot().joinToString("\n") { e ->
        val time = fmt.format(Date(e.timeMs))
        if (e.detail.isBlank()) "$time  ${e.stage}" else "$time  ${e.stage} — ${e.detail}"
    }
}

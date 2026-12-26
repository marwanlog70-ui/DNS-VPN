package com.mrdns.vpn.mrdns

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * One saved MR DNS Tunnel profile.
 *
 * connectionMode:
 *   "udp"      -> plain DNS queries over UDP/53 (fastest, blocked by some networks)
 *   "udp_tcp"  -> UDP first, falls back to TCP/53 if a query is not answered within timeout
 */
data class MrDnsConfig(
    var name: String = "MR DNS",
    var domain: String = "",          // DNS Tunnel Domain, e.g. tun.example.com
    var serverIp: String = "",        // VPS Server IP (the authoritative DNS server for `domain`)
    var serverPort: Int = 53,         // DNS Server Port
    var secret: String = "",          // Authentication Password / Secret
    var connectionMode: String = "udp_tcp",
    var mtu: Int = 1200,              // keep well under 1500: payload is fragmented into DNS labels
    var queryTimeoutMs: Int = 4000,
    var retryCount: Int = 3
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("name", name)
        put("domain", domain)
        put("serverIp", serverIp)
        put("serverPort", serverPort)
        put("secret", secret)
        put("connectionMode", connectionMode)
        put("mtu", mtu)
        put("queryTimeoutMs", queryTimeoutMs)
        put("retryCount", retryCount)
    }

    fun isValid(): Boolean =
        domain.isNotBlank() && serverIp.isNotBlank() && secret.isNotBlank() &&
            serverPort in 1..65535 && mtu in 576..1400 && queryTimeoutMs in 500..20000 && retryCount in 1..10

    companion object {
        fun fromJson(o: JSONObject): MrDnsConfig = MrDnsConfig(
            name = o.optString("name", "MR DNS"),
            domain = o.optString("domain", ""),
            serverIp = o.optString("serverIp", ""),
            serverPort = o.optInt("serverPort", 53),
            secret = o.optString("secret", ""),
            connectionMode = o.optString("connectionMode", "udp_tcp"),
            mtu = o.optInt("mtu", 1200),
            queryTimeoutMs = o.optInt("queryTimeoutMs", 4000),
            retryCount = o.optInt("retryCount", 3)
        )
    }
}

/** Local storage for saved MR DNS configs. Plain SharedPreferences (same trust model as the rest of the app). */
object MrDnsConfigStore {
    private const val PREFS = "mrdns_configs"
    private const val KEY_LIST = "configs"
    private const val KEY_LAST = "last_selected"

    fun list(context: Context): List<MrDnsConfig> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_LIST, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).map { MrDnsConfig.fromJson(arr.getJSONObject(it)) }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun save(context: Context, config: MrDnsConfig) {
        val current = list(context).toMutableList()
        val idx = current.indexOfFirst { it.name == config.name }
        if (idx >= 0) current[idx] = config else current.add(config)
        persist(context, current)
        setLastSelected(context, config.name)
    }

    fun delete(context: Context, name: String) {
        val current = list(context).filterNot { it.name == name }
        persist(context, current)
    }

    fun setLastSelected(context: Context, name: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_LAST, name).apply()
    }

    fun lastSelected(context: Context): MrDnsConfig? {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val name = prefs.getString(KEY_LAST, null) ?: return null
        return list(context).find { it.name == name }
    }

    private fun persist(context: Context, configs: List<MrDnsConfig>) {
        val arr = JSONArray()
        configs.forEach { arr.put(it.toJson()) }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_LIST, arr.toString()).apply()
    }
}

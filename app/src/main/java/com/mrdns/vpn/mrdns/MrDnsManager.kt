package com.mrdns.vpn.mrdns

import android.content.Context
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket

/**
 * Public entry point used by MainActivity (config CRUD + Test DNS / Test Tunnel buttons) and by
 * DnsVpnService (actual Connect/Disconnect once the TUN is established). Keeping this separate
 * from DnsVpnService means the existing legacy DNS-forwarder mode is completely untouched.
 */
object MrDnsManager {
    @Volatile private var tunnel: MrDnsTunnel? = null
    @Volatile private var pumpThread: Thread? = null

    fun savedConfigs(context: Context): List<MrDnsConfig> = MrDnsConfigStore.list(context)

    fun saveConfig(context: Context, config: MrDnsConfig) = MrDnsConfigStore.save(context, config)

    fun deleteConfig(context: Context, name: String) = MrDnsConfigStore.delete(context, name)

    fun currentState(): MrDnsConnState = tunnel?.state ?: MrDnsConnState.IDLE

    fun isRunning(): Boolean = pumpThread?.isAlive == true

    /**
     * "Test DNS": only checks that *something* answers on the configured server:port.
     * Does not require a valid secret and does not touch any session state.
     */
    fun testDns(
        config: MrDnsConfig,
        protectUdp: (DatagramSocket) -> Boolean,
        protectTcp: (Socket) -> Boolean
    ): Boolean {
        MrDnsLogger.log(MrDnsStage.TEST_DNS, "probing ${config.serverIp}:${config.serverPort}")
        val ok = MrDnsClient(config, protectUdp, protectTcp).testDns()
        if (ok) MrDnsLogger.log(MrDnsStage.TEST_DNS, "reachable") else MrDnsLogger.error(
            MrDnsStage.ERROR, MrDnsFailure.DNS_RESOLUTION_FAILURE, config.serverIp, config.serverPort
        )
        return ok
    }

    /**
     * "Test Tunnel": runs the full HELLO/auth handshake and reports success/failure with a specific
     * diagnostic. Does NOT attach to the TUN interface and does not route any traffic -- this only
     * proves the VPS, domain delegation and secret are correctly configured.
     */
    fun testTunnel(
        config: MrDnsConfig,
        protectUdp: (DatagramSocket) -> Boolean,
        protectTcp: (Socket) -> Boolean
    ): Boolean = MrDnsTunnel(config, protectUdp, protectTcp).testHandshake()

    /** Starts the real tunnel against an already-established VPN TUN fd. Returns once the pump thread is launched. */
    fun connect(
        config: MrDnsConfig,
        tunInput: FileInputStream,
        tunOutput: FileOutputStream,
        protectUdp: (DatagramSocket) -> Boolean,
        protectTcp: (Socket) -> Boolean
    ) {
        disconnect() // ensure no previous session is still running
        val t = MrDnsTunnel(config, protectUdp, protectTcp)
        tunnel = t
        val thread = Thread({ t.run(tunInput, tunOutput) }, "mrdns-tunnel")
        thread.isDaemon = true
        pumpThread = thread
        thread.start()
    }

    fun disconnect() {
        tunnel?.stop()
        pumpThread?.let { if (it.isAlive) it.join(2000) }
        tunnel = null
        pumpThread = null
    }
}

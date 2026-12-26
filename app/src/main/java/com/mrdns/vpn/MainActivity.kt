package com.mrdns.vpn

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import com.mrdns.vpn.mrdns.MrDnsConfig
import com.mrdns.vpn.mrdns.MrDnsManager
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var legacyStatus: TextView
    private lateinit var protocolSpinner: Spinner
    private lateinit var legacySection: LinearLayout
    private lateinit var mrDnsSection: LinearLayout

    // MR DNS fields
    private lateinit var fieldName: EditText
    private lateinit var fieldDomain: EditText
    private lateinit var fieldServerIp: EditText
    private lateinit var fieldServerPort: EditText
    private lateinit var fieldSecret: EditText
    private lateinit var fieldMode: Spinner
    private lateinit var fieldMtu: EditText
    private lateinit var fieldTimeout: EditText
    private lateinit var fieldRetry: EditText
    private lateinit var savedConfigsSpinner: Spinner
    private lateinit var tunnelStatus: TextView

    private val requestCode = 701
    private var pendingStartProtocol: String = DnsVpnService.PROTOCOL_LEGACY_DNS_FORWARD

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(28, 36, 28, 36)
            setBackgroundColor(Color.rgb(11, 15, 20))
        }

        fun text(value: String, size: Float, color: Int) = TextView(this).apply {
            text = value; textSize = size; setTextColor(color); gravity = Gravity.CENTER
        }
        fun sectionLabel(value: String) = TextView(this).apply {
            text = value; textSize = 13f; setTextColor(Color.rgb(29, 185, 84))
            setPadding(0, 28, 0, 6)
        }

        root.addView(text("DNS VPN", 28f, Color.WHITE))
        root.addView(text("Choose a protocol below", 13f, Color.LTGRAY))

        protocolSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                listOf("Legacy DNS Forward", "MR DNS Tunnel")
            )
        }
        root.addView(protocolSpinner, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, 24, 0, 8) })

        // ---------------- Legacy section (original behaviour, untouched) ----------------
        legacySection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        legacySection.addView(text("105.73.34.105 : 53", 16f, Color.rgb(29, 185, 84)))
        legacySection.addView(text("DNS over UDP • TCP fallback for truncated replies", 12f, Color.LTGRAY))
        legacyStatus = text("Status: Disconnected", 15f, Color.WHITE)
        legacySection.addView(legacyStatus, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, 20, 0, 12) })
        legacySection.addView(Button(this).apply {
            text = "START"
            setOnClickListener {
                pendingStartProtocol = DnsVpnService.PROTOCOL_LEGACY_DNS_FORWARD
                requestVpnAndStart()
            }
        })
        legacySection.addView(Button(this).apply {
            text = "STOP"
            setOnClickListener {
                startService(Intent(this@MainActivity, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                legacyStatus.text = "Status: Stopping"
            }
        })
        legacySection.addView(text("This mode only forwards IPv4 DNS requests through the configured resolver.", 11f, Color.LTGRAY))
        root.addView(legacySection)

        // ---------------- MR DNS Tunnel section (new) ----------------
        mrDnsSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; visibility = View.GONE }

        mrDnsSection.addView(sectionLabel("Saved configs"))
        savedConfigsSpinner = Spinner(this)
        mrDnsSection.addView(savedConfigsSpinner)
        savedConfigsSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                val configs = MrDnsManager.savedConfigs(this@MainActivity)
                if (position in configs.indices) fillFields(configs[position])
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        fun labeledField(label: String, hint: String, inputType: Int = InputType.TYPE_CLASS_TEXT): EditText {
            mrDnsSection.addView(sectionLabel(label))
            val et = EditText(this).apply { this.hint = hint; this.inputType = inputType }
            mrDnsSection.addView(et)
            return et
        }

        fieldName = labeledField("Config Name", "e.g. My VPS")
        fieldDomain = labeledField("DNS Tunnel Domain", "tun.example.com")
        fieldServerIp = labeledField("VPS Server IP", "203.0.113.10")
        fieldServerPort = labeledField("DNS Server Port", "53", InputType.TYPE_CLASS_NUMBER)
        fieldSecret = labeledField("Authentication Password / Secret", "shared secret", InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_CLASS_TEXT)

        mrDnsSection.addView(sectionLabel("Connection Mode"))
        fieldMode = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, listOf("udp_tcp", "udp", "tcp"))
        }
        mrDnsSection.addView(fieldMode)

        fieldMtu = labeledField("MTU", "1200", InputType.TYPE_CLASS_NUMBER)
        fieldTimeout = labeledField("Query Timeout (ms)", "4000", InputType.TYPE_CLASS_NUMBER)
        fieldRetry = labeledField("Retry Count", "3", InputType.TYPE_CLASS_NUMBER)

        mrDnsSection.addView(sectionLabel("Tunnel Status"))
        tunnelStatus = text("Status: Idle", 15f, Color.WHITE)
        mrDnsSection.addView(tunnelStatus, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, 4, 0, 16) })

        mrDnsSection.addView(Button(this).apply {
            text = "Save Config"
            setOnClickListener { saveCurrentConfig() }
        })
        mrDnsSection.addView(Button(this).apply {
            text = "Test DNS"
            setOnClickListener { runTest(isTunnel = false) }
        })
        mrDnsSection.addView(Button(this).apply {
            text = "Test Tunnel"
            setOnClickListener { runTest(isTunnel = true) }
        })
        mrDnsSection.addView(Button(this).apply {
            text = "Connect"
            setOnClickListener {
                val cfg = readFieldsAsConfig()
                if (!cfg.isValid()) { toast("Fill in Domain, VPS IP and Secret correctly first"); return@setOnClickListener }
                MrDnsManager.saveConfig(this@MainActivity, cfg)
                pendingStartProtocol = DnsVpnService.PROTOCOL_MR_DNS_TUNNEL
                requestVpnAndStart()
            }
        })
        mrDnsSection.addView(Button(this).apply {
            text = "Disconnect"
            setOnClickListener {
                startService(Intent(this@MainActivity, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                tunnelStatus.text = "Status: Stopping"
            }
        })
        mrDnsSection.addView(Button(this).apply {
            text = "View Log"
            setOnClickListener { startActivity(Intent(this@MainActivity, LogActivity::class.java)) }
        })
        mrDnsSection.addView(text(
            "Real internet access depends on install-mr-dns.sh being deployed on the VPS and the domain's NS records pointing to it. Use Test DNS / Test Tunnel before Connect.",
            11f, Color.LTGRAY
        ))
        root.addView(mrDnsSection)

        protocolSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                legacySection.visibility = if (position == 0) View.VISIBLE else View.GONE
                mrDnsSection.visibility = if (position == 1) View.VISIBLE else View.GONE
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        val scroll = ScrollView(this)
        scroll.addView(root, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        setContentView(scroll)

        refreshSavedConfigsSpinner()
        MrDnsManager.savedConfigs(this).let { if (it.isNotEmpty()) fillFields(it.first()) }
    }

    override fun onResume() {
        super.onResume()
        updateStatusLabels()
    }

    private fun updateStatusLabels() {
        legacyStatus.text = if (DnsVpnService.running && DnsVpnService.activeProtocol == DnsVpnService.PROTOCOL_LEGACY_DNS_FORWARD)
            "Status: Connected" else "Status: Disconnected"
        tunnelStatus.text = "Status: ${MrDnsManager.currentState()}"
    }

    private fun refreshSavedConfigsSpinner() {
        val names = MrDnsManager.savedConfigs(this).map { it.name }.ifEmpty { listOf("(no saved configs)") }
        savedConfigsSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, names)
    }

    private fun fillFields(c: MrDnsConfig) {
        fieldName.setText(c.name)
        fieldDomain.setText(c.domain)
        fieldServerIp.setText(c.serverIp)
        fieldServerPort.setText(c.serverPort.toString())
        fieldSecret.setText(c.secret)
        fieldMtu.setText(c.mtu.toString())
        fieldTimeout.setText(c.queryTimeoutMs.toString())
        fieldRetry.setText(c.retryCount.toString())
        val modeIdx = listOf("udp_tcp", "udp", "tcp").indexOf(c.connectionMode).coerceAtLeast(0)
        fieldMode.setSelection(modeIdx)
    }

    private fun readFieldsAsConfig(): MrDnsConfig = MrDnsConfig(
        name = fieldName.text.toString().ifBlank { "MR DNS" },
        domain = fieldDomain.text.toString().trim(),
        serverIp = fieldServerIp.text.toString().trim(),
        serverPort = fieldServerPort.text.toString().toIntOrNull() ?: 53,
        secret = fieldSecret.text.toString(),
        connectionMode = fieldMode.selectedItem?.toString() ?: "udp_tcp",
        mtu = fieldMtu.text.toString().toIntOrNull() ?: 1200,
        queryTimeoutMs = fieldTimeout.text.toString().toIntOrNull() ?: 4000,
        retryCount = fieldRetry.text.toString().toIntOrNull() ?: 3
    )

    private fun saveCurrentConfig() {
        val cfg = readFieldsAsConfig()
        if (!cfg.isValid()) { toast("Check the fields: domain / VPS IP / secret / numeric ranges"); return }
        MrDnsManager.saveConfig(this, cfg)
        refreshSavedConfigsSpinner()
        toast("Saved \"${cfg.name}\"")
    }

    private fun runTest(isTunnel: Boolean) {
        val cfg = readFieldsAsConfig()
        if (cfg.domain.isBlank() || cfg.serverIp.isBlank()) { toast("Fill in Domain and VPS Server IP first"); return }
        // Test DNS/Test Tunnel use plain unprotected sockets here (no active VpnService session yet),
        // so protect() is a no-op pass-through -- this matches real conditions before Connect is pressed.
        toast(if (isTunnel) "Testing tunnel (handshake)..." else "Testing DNS...")
        thread {
            val ok = if (isTunnel) {
                MrDnsManager.testTunnel(cfg, { true }, { true })
            } else {
                MrDnsManager.testDns(cfg, { true }, { true })
            }
            runOnUiThread {
                toast(if (ok) "OK — see View Log for details" else "Failed — see View Log for the exact reason")
            }
        }
    }

    private fun requestVpnAndStart() {
        val prepare = VpnService.prepare(this)
        if (prepare != null) startActivityForResult(prepare, requestCode) else startVpn(pendingStartProtocol)
    }

    private fun startVpn(protocol: String) {
        val intent = Intent(this, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            .putExtra(DnsVpnService.EXTRA_PROTOCOL, protocol)
        if (protocol == DnsVpnService.PROTOCOL_MR_DNS_TUNNEL) {
            intent.putExtra(DnsVpnService.EXTRA_CONFIG_NAME, fieldName.text.toString())
        }
        startForegroundService(intent)
        if (protocol == DnsVpnService.PROTOCOL_MR_DNS_TUNNEL) tunnelStatus.text = "Status: Starting"
        else legacyStatus.text = "Status: Starting"
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == this.requestCode && resultCode == RESULT_OK) startVpn(pendingStartProtocol)
        else if (requestCode == this.requestCode) toast("VPN permission denied")
    }
}

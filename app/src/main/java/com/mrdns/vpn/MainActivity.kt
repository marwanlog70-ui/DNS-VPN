package com.mrdns.vpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.graphics.Color
import android.view.Gravity
import android.view.ViewGroup

class MainActivity : Activity() {
    private lateinit var status: TextView
    private val requestCode = 701

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(28, 36, 28, 36)
            setBackgroundColor(Color.rgb(11, 15, 20))
        }
        fun text(value: String, size: Float, color: Int) = TextView(this).apply {
            text = value; textSize = size; setTextColor(color); gravity = Gravity.CENTER
        }
        root.addView(text("DNS VPN", 30f, Color.WHITE))
        root.addView(text("105.73.34.105 : 53", 18f, Color.rgb(29,185,84)))
        root.addView(text("DNS over UDP • TCP fallback for truncated replies", 13f, Color.LTGRAY))
        status = text("Status: Disconnected", 16f, Color.WHITE)
        val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        lp.setMargins(0, 36, 0, 18)
        root.addView(status, lp)

        val start = Button(this).apply {
            text = "START"
            setOnClickListener {
                val prepare = VpnService.prepare(this@MainActivity)
                if (prepare != null) startActivityForResult(prepare, requestCode)
                else startVpn()
            }
        }
        val stop = Button(this).apply {
            text = "STOP"
            setOnClickListener {
                startService(Intent(this@MainActivity, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                status.text = "Status: Stopping"
            }
        }
        root.addView(start, LinearLayout.LayoutParams(-1, -2))
        root.addView(stop, LinearLayout.LayoutParams(-1, -2))
        root.addView(text("This app routes IPv4 DNS requests through the configured resolver.", 12f, Color.LTGRAY))
        setContentView(root)
    }

    private fun startVpn() {
        val intent = Intent(this, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
        startForegroundService(intent)
        status.text = "Status: Starting"
    }

    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == this.requestCode && resultCode == RESULT_OK) startVpn()
        else if (requestCode == this.requestCode) status.text = "Status: VPN permission denied"
    }
}

package com.mrdns.vpn

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.mrdns.vpn.mrdns.MrDnsLogger

/**
 * Connection log screen: shows every [MR-DNS] stage line (Initializing, Testing DNS, Connecting to
 * VPS, Authenticating, Establishing Tunnel, VPN Interface Ready, Internet Connected, Reconnecting,
 * Disconnected, Error) plus the specific failure reason for Error lines, auto-refreshing live.
 */
class LogActivity : Activity() {
    private lateinit var logView: TextView
    private lateinit var scroll: ScrollView
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    private var autoRefresh: Runnable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 32, 24, 24)
            setBackgroundColor(Color.rgb(11, 15, 20))
        }
        root.addView(TextView(this).apply {
            text = "MR DNS Tunnel — Connection Log"
            textSize = 18f
            setTextColor(Color.WHITE)
        })

        val buttons = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        buttons.addView(Button(this).apply {
            text = "Copy"
            setOnClickListener {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("MR DNS log", MrDnsLogger.dump()))
                Toast.makeText(this@LogActivity, "Copied", Toast.LENGTH_SHORT).show()
            }
        })
        buttons.addView(Button(this).apply {
            text = "Clear"
            setOnClickListener { MrDnsLogger.clear(); refresh() }
        })
        root.addView(buttons)

        logView = TextView(this).apply {
            setTextColor(Color.rgb(200, 220, 200))
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setPadding(0, 16, 0, 0)
        }
        scroll = ScrollView(this)
        scroll.addView(logView)
        root.addView(scroll, LinearLayout.LayoutParams(-1, -1))
        setContentView(root)

        refresh()
    }

    private fun refresh() {
        val entries = MrDnsLogger.snapshot()
        val sb = StringBuilder()
        entries.forEach { e ->
            val time = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US).format(java.util.Date(e.timeMs))
            sb.append(time).append("  ").append(e.stage)
            if (e.detail.isNotBlank()) sb.append(" — ").append(e.detail)
            sb.append('\n')
        }
        if (entries.isEmpty()) sb.append("(no log entries yet — press Test DNS, Test Tunnel or Connect)")
        logView.text = sb.toString()
        scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
    }

    override fun onResume() {
        super.onResume()
        val r = object : Runnable {
            override fun run() {
                refresh()
                handler.postDelayed(this, 800)
            }
        }
        autoRefresh = r
        handler.post(r)
    }

    override fun onPause() {
        super.onPause()
        autoRefresh?.let { handler.removeCallbacks(it) }
    }
}

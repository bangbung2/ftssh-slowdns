package id.ftssh.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import id.ftssh.tunnel.QTypes
import id.ftssh.tunnel.TunnelState
import org.json.JSONObject

class MainActivity : Activity() {
    private lateinit var etServer: EditText
    private lateinit var etDomain: EditText
    private lateinit var etLocalPort: EditText
    private lateinit var spinnerQtype: Spinner
    private lateinit var etSshUser: EditText
    private lateinit var etSshPass: EditText
    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private val handler = Handler(Looper.getMainLooper())
    private var ticker: Runnable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("ftssh", Context.MODE_PRIVATE)
        fun pref(key: String, def: String) = prefs.getString(key, def) ?: def

        fun field(hint: String, value: String): EditText {
            val et = EditText(this)
            et.hint = hint
            et.setText(value)
            et.setSingleLine(true)
            return et
        }
        fun label(text: String): TextView {
            val tv = TextView(this)
            tv.text = text
            tv.textSize = 13f
            tv.setPadding(0, 18, 0, 2)
            return tv
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 32, 48, 48)
        }
        val scroll = ScrollView(this)
        scroll.addView(root)

        val title = TextView(this).apply {
            text = "FT SSH SlowDNS"
            textSize = 24f
            setTypeface(typeface, Typeface.BOLD)
        }
        root.addView(title)
        root.addView(TextView(this).apply {
            text = "Tunnel DNS ke SSH port 22 di VPS. Setelah tersambung, " +
                "arahkan aplikasi SSH ke 127.0.0.1:2222."
            textSize = 13f
        })

        root.addView(label("Server DNS tunnel (IP:53 VPS)"))
        etServer = field("mis. 85.209.231.98:53", pref("server", "85.209.231.98:53"))
        root.addView(etServer)

        root.addView(label("Domain NS tunnel"))
        etDomain = field("mis. ns-ft98.1bin.ccwu.cc", pref("domain", "ns-ft98.1bin.ccwu.cc"))
        root.addView(etDomain)

        root.addView(label("QType (pilihan jenis query DNS)"))
        spinnerQtype = Spinner(this)
        val items = QTypes.ALL.map { "${it.name} (${it.code}) · ${it.tier}" }
        spinnerQtype.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, items)
        val savedQ = pref("qtype", "TXT")
        val idx = QTypes.ALL.indexOfFirst { it.name.equals(savedQ, ignoreCase = true) }
        if (idx >= 0) spinnerQtype.setSelection(idx)
        root.addView(spinnerQtype)
        root.addView(TextView(this).apply {
            text = "TXT/MX/NULL paling umum lolos resolver. QType langka " +
                "perlu jalur langsung ke IP server VPS."
            textSize = 12f
        })

        root.addView(label("Port forward lokal"))
        etLocalPort = field("2222", pref("localport", "2222"))
        root.addView(etLocalPort)

        root.addView(label("Username SSH (untuk config, opsional)"))
        etSshUser = field("username dari panel", pref("sshuser", ""))
        root.addView(etSshUser)

        root.addView(label("Password SSH (untuk config, opsional)"))
        etSshPass = field("password dari panel", pref("sshpass", ""))
        etSshPass.inputType = android.text.InputType.TYPE_CLASS_TEXT or
            android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        root.addView(etSshPass)

        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 28, 0, 0)
        }
        val btnConnect = Button(this).apply { text = "Sambungkan" }
        val btnStop = Button(this).apply { text = "Putuskan" }
        btnConnect.setOnClickListener { connect() }
        btnStop.setOnClickListener { disconnect() }
        row.addView(btnConnect)
        row.addView(btnStop)
        root.addView(row)

        tvStatus = TextView(this).apply {
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, 24, 0, 8)
        }
        root.addView(tvStatus)

        val row2 = LinearLayout(this)
        val btnCopyConfig = Button(this).apply { text = "Salin config" }
        val btnCopySsh = Button(this).apply { text = "Salin perintah SSH" }
        btnCopyConfig.setOnClickListener { copyText(configJson(), "Konfigurasi tersalin") }
        btnCopySsh.setOnClickListener { copyText(sshCommand(), "Perintah SSH tersalin") }
        row2.addView(btnCopyConfig)
        row2.addView(btnCopySsh)
        root.addView(row2)

        root.addView(label("Log"))
        tvLog = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(false)
        }
        root.addView(tvLog)
        setContentView(scroll)

        val r = object : Runnable {
            override fun run() {
                tvStatus.text = TunnelState.status
                tvLog.text = TunnelState.snapshot()
                handler.postDelayed(this, 700)
            }
        }
        ticker = r
        handler.post(r)
    }

    override fun onDestroy() {
        ticker?.let { handler.removeCallbacks(it) }
        super.onDestroy()
    }

    private fun selectedQtype() = QTypes.ALL[spinnerQtype.selectedItemPosition]

    private fun savePrefs() {
        getSharedPreferences("ftssh", Context.MODE_PRIVATE).edit()
            .putString("server", etServer.text.toString().trim())
            .putString("domain", etDomain.text.toString().trim())
            .putString("qtype", selectedQtype().name)
            .putString("localport", etLocalPort.text.toString().trim())
            .putString("sshuser", etSshUser.text.toString().trim())
            .putString("sshpass", etSshPass.text.toString())
            .apply()
    }

    private fun connect() {
        val server = etServer.text.toString().trim()
        val domain = etDomain.text.toString().trim().trimEnd('.').lowercase()
        val localPort = etLocalPort.text.toString().trim().toIntOrNull() ?: 2222
        if (!server.contains(":") || domain.isEmpty()) {
            Toast.makeText(this, "Server (IP:53) dan domain NS wajib diisi", Toast.LENGTH_LONG).show()
            return
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 7)
        }
        savePrefs()
        val q = selectedQtype()
        val intent = Intent(this, TunnelService::class.java).apply {
            putExtra(TunnelService.EXTRA_SERVER, server)
            putExtra(TunnelService.EXTRA_DOMAIN, domain)
            putExtra(TunnelService.EXTRA_QTYPE_NAME, q.name)
            putExtra(TunnelService.EXTRA_QTYPE_CODE, q.code)
            putExtra(TunnelService.EXTRA_LOCAL_PORT, localPort)
        }
        TunnelState.log("memulai tunnel server=$server qtype=${q.name} port=$localPort")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun disconnect() {
        val intent = Intent(this, TunnelService::class.java).apply {
            action = TunnelService.ACTION_STOP
        }
        startService(intent)
        stopService(Intent(this, TunnelService::class.java))
        TunnelState.status = "Berhenti"
    }

    private fun configJson(): String {
        val o = JSONObject()
        o.put("server_dns", etServer.text.toString().trim())
        o.put("domain_ns", etDomain.text.toString().trim())
        o.put("qtype", selectedQtype().name)
        o.put("qtype_code", selectedQtype().code)
        o.put("ssh_port_vps", 22)
        o.put("local_port", etLocalPort.text.toString().trim().ifEmpty { "2222" })
        o.put("ssh_user", etSshUser.text.toString().trim())
        o.put("ssh_password", etSshPass.text.toString())
        return o.toString(2)
    }

    private fun sshCommand(): String {
        val user = etSshUser.text.toString().trim().ifEmpty { "USERNAME" }
        val port = etLocalPort.text.toString().trim().ifEmpty { "2222" }
        return "ssh -N -D 1080 -p $port $user@127.0.0.1"
    }

    private fun copyText(text: String, msg: String) {
        val cm = getSystemService(ClipboardManager::class.java)
        cm.setPrimaryClip(ClipData.newPlainText("ftssh", text))
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}

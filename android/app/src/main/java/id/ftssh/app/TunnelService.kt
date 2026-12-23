package id.ftssh.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import id.ftssh.tunnel.TunnelClient
import id.ftssh.tunnel.TunnelState

class TunnelService : Service() {
    private var client: TunnelClient? = null
    private var thread: Thread? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        val server = intent?.getStringExtra(EXTRA_SERVER) ?: "85.209.231.98:53"
        val domain = intent?.getStringExtra(EXTRA_DOMAIN) ?: "ns-ft98.1bin.ccwu.cc"
        val qname = intent?.getStringExtra(EXTRA_QTYPE_NAME) ?: "TXT"
        val qcode = intent?.getIntExtra(EXTRA_QTYPE_CODE, 16) ?: 16
        val localPort = intent?.getIntExtra(EXTRA_LOCAL_PORT, 2222) ?: 2222

        startForegroundWithNotification(qname)
        stopClient()
        TunnelState.status = "Menghubungi tunnel…"
        val c = TunnelClient(
            serverHostPort = server,
            domain = domain,
            qtypeName = qname,
            qtypeCode = qcode,
            localPort = localPort,
            log = { TunnelState.log(it) },
            onStatus = { TunnelState.status = it },
        )
        client = c
        thread = Thread {
            try {
                c.run()
            } catch (e: Exception) {
                TunnelState.log("fatal: ${e.message}")
                TunnelState.status = "Gagal: ${e.message}"
            }
        }.apply { name = "ftssh-tunnel"; isDaemon = true; start() }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopClient()
        TunnelState.status = "Berhenti"
        super.onDestroy()
    }

    private fun stopClient() {
        try { client?.stop() } catch (_: Exception) {}
        client = null
    }

    private fun startForegroundWithNotification(qtype: String) {
        val nm = getSystemService(NotificationManager::class.java)
        val channelId = "ftssh_tunnel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(channelId, "Tunnel FT SSH", NotificationManager.IMPORTANCE_LOW))
        }
        val notif = Notification.Builder(this, channelId)
            .setContentTitle("FT SSH SlowDNS aktif")
            .setContentText("Tunnel DNS QType $qtype berjalan")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    companion object {
        const val ACTION_STOP = "id.ftssh.app.STOP"
        const val EXTRA_SERVER = "server"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_QTYPE_NAME = "qtype_name"
        const val EXTRA_QTYPE_CODE = "qtype_code"
        const val EXTRA_LOCAL_PORT = "local_port"
        private const val NOTIF_ID = 4211
    }
}

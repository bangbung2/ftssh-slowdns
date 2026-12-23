package id.ftssh.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import id.ftssh.tunnel.TunnelClient
import id.ftssh.tunnel.TunnelState
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Service tunnel. Dua mode:
 * - "ssh": foreground service biasa — TunnelClient membuka listener
 *   127.0.0.1:<port> untuk aplikasi SSH eksternal.
 * - "vpn": VpnService penuh — setelah server menetapkan IP virtual,
 *   perangkat TUN dibuat (addAddress IP sesi, route default 0.0.0.0/0,
 *   DNS = DNS dalam VPN) dan paket IP mengalir lewat tunnel DNS.
 *   Socket UDP tunnel sendiri di-protect() agar tidak loop ke TUN.
 */
class TunnelService : VpnService() {
    private var client: TunnelClient? = null
    private var thread: Thread? = null

    // Antrian paket TUN <-> TunnelClient (mode vpn)
    private val packetIn = LinkedBlockingQueue<ByteArray>(128)
    private val packetOut = LinkedBlockingQueue<ByteArray>(128)
    private var tunFd: ParcelFileDescriptor? = null
    private var tunIn: FileInputStream? = null
    private var tunOut: FileOutputStream? = null
    @Volatile private var tunRunning = false
    private var tunReader: Thread? = null
    private var tunWriter: Thread? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var tunUpCount = 0
    @Volatile private var tunDownCount = 0

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun onRevoke() {
        TunnelState.log("VPN dicabut sistem (onRevoke)")
        stopAll()
        stopSelf()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopAll()
            stopSelf()
            return START_NOT_STICKY
        }
        val server = intent?.getStringExtra(EXTRA_SERVER) ?: "85.209.231.98:53"
        val domain = intent?.getStringExtra(EXTRA_DOMAIN) ?: "ns-ft98.1bin.ccwu.cc"
        val qname = intent?.getStringExtra(EXTRA_QTYPE_NAME) ?: "TXT"
        val qcode = intent?.getIntExtra(EXTRA_QTYPE_CODE, 16) ?: 16
        val localPort = intent?.getIntExtra(EXTRA_LOCAL_PORT, 2222) ?: 2222
        val mode = intent?.getStringExtra(EXTRA_MODE) ?: "ssh"
        val token = intent?.getStringExtra(EXTRA_TOKEN) ?: ""
        val innerDns = intent?.getStringExtra(EXTRA_INNER_DNS) ?: "1.1.1.1"

        startForegroundWithNotification(qname, mode)
        stopClient()
        packetIn.clear()
        packetOut.clear()

        if (mode == "vpn") {
            TunnelState.status = "VPN: menghubungi tunnel…"
            val c = TunnelClient(
                serverHostPort = server,
                domain = domain,
                qtypeName = qname,
                qtypeCode = qcode,
                localPort = localPort,
                mode = "vpn",
                token = token,
                packetIn = packetIn,
                packetOut = packetOut,
                onAssignedIp = { ip ->
                    mainHandler.post { establishTun(ip, innerDns) }
                },
                protectSocket = { sock: DatagramSocket -> protect(sock) },
                log = { TunnelState.log(it) },
                onStatus = { TunnelState.status = it },
            )
            client = c
        } else {
            TunnelState.status = "Menghubungi tunnel…"
            val c = TunnelClient(
                serverHostPort = server,
                domain = domain,
                qtypeName = qname,
                qtypeCode = qcode,
                localPort = localPort,
                mode = "ssh",
                token = token,
                log = { TunnelState.log(it) },
                onStatus = { TunnelState.status = it },
            )
            client = c
        }
        val myClient = client!!
        thread = Thread {
            try {
                myClient.run()
            } catch (e: Exception) {
                // Exception dari sesi lama (mis. socket ditutup saat reconnect)
                // bukan kegagalan sesi yang sedang berjalan.
                if (client === myClient) {
                    TunnelState.log("fatal: ${e.message}")
                    TunnelState.status = "Gagal: ${e.message}"
                } else {
                    TunnelState.log("sesi lama berakhir: ${e.message}")
                }
            }
        }.apply { name = "ftssh-tunnel"; isDaemon = true; start() }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopAll()
        TunnelState.status = "Berhenti"
        super.onDestroy()
    }

    private fun stopAll() {
        stopClient()
    }

    private fun stopClient() {
        try { client?.stop() } catch (_: Exception) {}
        client = null
        closeTun()
    }

    /** Membuat perangkat TUN dengan IP virtual dari server, lalu menjalankan bridge I/O. */
    private fun establishTun(assignedIp: String, innerDns: String) {
        try {
            closeTun()
            val dns = innerDns.trim().ifEmpty { "1.1.1.1" }
            val dnsOk = dns.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))
            val builder = Builder()
                .setBlocking(true)
                .setSession("FT SSH SlowDNS")
                .setMtu(1400)
                .addAddress(assignedIp, 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(if (dnsOk) dns else "1.1.1.1")
            val fd = builder.establish()
            if (fd == null) {
                TunnelState.log("gagal membuat TUN (establish null) — izin VPN mungkin belum diberikan")
                TunnelState.status = "Gagal membuat VPN TUN"
                return
            }
            tunFd = fd
            tunIn = FileInputStream(fd.fileDescriptor)
            tunOut = FileOutputStream(fd.fileDescriptor)
            tunRunning = true
            tunUpCount = 0
            tunDownCount = 0
            TunnelState.log("TUN aktif ip=$assignedIp dns=${if (dnsOk) dns else "1.1.1.1"}")
            // Socket tunnel dilindungi lagi sekarang setelah TUN ada —
            // ini yang mencegah query tunnel loop ke dalam TUN sendiri.
            client?.onTunEstablished()
            TunnelState.status = "VPN aktif — semua aplikasi lewat tunnel (IP $assignedIp)"

            // TUN -> tunnel
            tunReader = Thread {
                val tin = tunIn ?: return@Thread
                val buf = ByteArray(32767)
                var dropped = 0
                var readErrors = 0
                while (tunRunning) {
                    val n = try {
                        tin.read(buf)
                    } catch (e: Exception) {
                        if (!tunRunning) break
                        readErrors++
                        if (readErrors <= 3 || readErrors % 50 == 0) {
                            TunnelState.log("baca TUN error ke-$readErrors (${e.javaClass.simpleName}: ${e.message}) — coba lanjut")
                        }
                        try { Thread.sleep(100) } catch (_: InterruptedException) {}
                        continue
                    }
                    if (n < 0) break
                    if (n > 0) {
                        val pkt = buf.copyOf(n)
                        if (packetIn.offer(pkt, 3, TimeUnit.SECONDS)) {
                            val c = ++tunUpCount
                            if (c == 1 || c == 25 || c == 100 || c == 500 || c % 1000 == 0) {
                                TunnelState.log("paket TUN->tunnel: $c")
                            }
                        } else {
                            dropped++
                            if (dropped == 1 || dropped % 50 == 0) {
                                TunnelState.log("antrian TUN penuh, paket dibuang (total $dropped)")
                            }
                        }
                    }
                }
            }.apply { name = "ftssh-tun-read"; isDaemon = true; start() }

            // tunnel -> TUN
            tunWriter = Thread {
                val tout = tunOut ?: return@Thread
                while (tunRunning) {
                    try {
                        val pkt = packetOut.poll(500, TimeUnit.MILLISECONDS) ?: continue
                        tout.write(pkt)
                        tout.flush()
                        val c = ++tunDownCount
                        if (c == 1 || c == 25 || c == 100 || c == 500 || c % 1000 == 0) {
                            TunnelState.log("paket tunnel->TUN: $c")
                        }
                    } catch (e: Exception) {
                        if (tunRunning) TunnelState.log("tulis TUN berakhir: ${e.message}")
                        break
                    }
                }
            }.apply { name = "ftssh-tun-write"; isDaemon = true; start() }
        } catch (e: Exception) {
            TunnelState.log("establish TUN gagal: ${e.message}")
            TunnelState.status = "Gagal membuat VPN TUN: ${e.message}"
        }
    }

    private fun closeTun() {
        tunRunning = false
        try { tunWriter?.interrupt() } catch (_: Exception) {}
        try { tunReader?.interrupt() } catch (_: Exception) {}
        try { tunIn?.close() } catch (_: Exception) {}
        try { tunOut?.close() } catch (_: Exception) {}
        try { tunFd?.close() } catch (_: Exception) {}
        tunIn = null; tunOut = null; tunFd = null
        tunReader = null; tunWriter = null
    }

    private fun startForegroundWithNotification(qtype: String, mode: String) {
        val nm = getSystemService(NotificationManager::class.java)
        val channelId = "ftssh_tunnel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(channelId, "Tunnel FT SSH", NotificationManager.IMPORTANCE_LOW))
        }
        val text = if (mode == "vpn")
            "VPN langsung lewat tunnel DNS (QType $qtype)"
        else
            "Tunnel DNS QType $qtype berjalan"
        val notif = Notification.Builder(this, channelId)
            .setContentTitle("FT SSH SlowDNS aktif")
            .setContentText(text)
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
        const val EXTRA_MODE = "mode"
        const val EXTRA_TOKEN = "token"
        const val EXTRA_INNER_DNS = "inner_dns"
        private const val NOTIF_ID = 4211
    }
}

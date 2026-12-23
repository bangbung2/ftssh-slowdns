package id.ftssh.tunnel

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.Locale

/**
 * Client tunnel APK: satu listener TCP lokal (127.0.0.1:port) yang
 * stream-nya diteruskan lewat DNS ke SSH server (port 22) di VPS.
 * Protokol identik dengan server Go & client desktop (PROTOCOL.md):
 * query berisi data upstream + ack downstream, jawaban berisi frame
 * downstream sesuai QType pilihan pengguna.
 *
 * Pemakaian: setelah tunnel tersambung, aplikasi SSH (JuiceSSH, ConnectBot,
 * Termux, dsb) diarahkan ke 127.0.0.1:<port lokal> — persis pola SlowDNS:
 *   ssh -N -p 2222 user@127.0.0.1         (terowongan SSH mentah)
 *   ssh -D 1080 -p 2222 user@127.0.0.1    (SOCKS5 lewat tunnel)
 */
class TunnelClient(
    private val serverHostPort: String,
    private val domain: String,
    private val qtypeName: String,
    private val qtypeCode: Int,
    private val localPort: Int,
    private val log: (String) -> Unit,
    private val onStatus: (String) -> Unit,
) {
    @Volatile private var running = true
    private var serverSocket: ServerSocket? = null
    private var udp: DatagramSocket? = null
    @Volatile private var currentLocal: Socket? = null
    private val random = SecureRandom()

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Exception) {}
        try { udp?.close() } catch (_: Exception) {}
        try { currentLocal?.close() } catch (_: Exception) {}
    }

    fun run() {
        val parts = serverHostPort.trim().split(":")
        require(parts.size == 2) { "format server harus IP:port, mis. 85.209.231.98:53" }
        val addr = InetAddress.getByName(parts[0])
        val port = parts[1].toInt()
        val socket = DatagramSocket()
        socket.connect(addr, port)
        udp = socket

        val listener = ServerSocket()
        listener.reuseAddress = true
        listener.bind(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), localPort))
        serverSocket = listener
        onStatus("Mendengarkan 127.0.0.1:$localPort — hubungkan aplikasi SSH ke sana")
        log("listen 127.0.0.1:$localPort -> DNS $serverHostPort domain=$domain qtype=$qtypeName")

        while (running) {
            val local = try {
                listener.accept()
            } catch (e: Exception) {
                if (running) log("accept gagal: ${e.message}")
                break
            }
            currentLocal = local
            try {
                handleConn(local)
            } catch (e: Exception) {
                log("sesi berakhir: ${e.message}")
                onStatus("Terputus: ${e.message}")
            } finally {
                try { local.close() } catch (_: Exception) {}
                currentLocal = null
            }
        }
        onStatus("Berhenti")
    }

    private class ByteQueue {
        private var buf = ByteArrayOutputStream()
        private var head = 0
        @Volatile var eof = false

        @Synchronized fun append(p: ByteArray) { buf.write(p) }
        @Synchronized fun available(): Int = buf.size() - head
        @Synchronized fun peek(n: Int): ByteArray {
            val all = buf.toByteArray()
            val m = minOf(n, all.size - head)
            return all.copyOfRange(head, head + m)
        }
        @Synchronized fun shift(n: Int) {
            head += n
            if (head > 8192) {
                val rest = buf.toByteArray().copyOfRange(head, buf.size())
                buf = ByteArrayOutputStream().apply { write(rest) }
                head = 0
            }
        }
    }

    private fun randomSid(): String {
        val b = ByteArray(4)
        random.nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }

    private fun query(sid: String, seq: Long, ack: Long, cmd: Int, data: ByteArray): Frame {
        var lastErr: Exception? = null
        repeat(5) {
            val id = random.nextInt(65536)
            val pkt = DnsCodec.buildQuery(id, domain, qtypeCode, sid, seq, ack, cmd, data)
            val sock = udp ?: throw IOException("socket UDP tertutup")
            sock.send(DatagramPacket(pkt, pkt.size))
            val deadline = System.currentTimeMillis() + 4000
            while (System.currentTimeMillis() < deadline) {
                sock.soTimeout =
                    maxOf(200, (deadline - System.currentTimeMillis()).toInt())
                val buf = ByteArray(4096)
                val resp = DatagramPacket(buf, buf.size)
                try {
                    sock.receive(resp)
                } catch (e: Exception) {
                    lastErr = e
                    break
                }
                try {
                    val (frame, rcode) = DnsCodec.decodeResponse(
                        buf.copyOf(resp.length), id, qtypeCode, domain)
                    if (rcode != 0) {
                        throw IOException(
                            "resolver/server menjawab rcode=$rcode untuk QType $qtypeName " +
                                "(mungkin QType ini diblokir jalur, atau belum diizinkan panel)")
                    }
                    return frame
                } catch (e: IllegalArgumentException) {
                    lastErr = e
                    continue // ID/paket lain: abaikan, tunggu sampai deadline
                }
            }
        }
        throw IOException("timeout ke server tunnel (coba QType lain, mis. TXT/MX): ${lastErr?.message}")
    }

    private fun handleConn(local: Socket) {
        val sid = randomSid()
        val queue = ByteQueue()
        Thread {
            val buf = ByteArray(4096)
            try {
                while (true) {
                    val n = local.getInputStream().read(buf)
                    if (n < 0) break
                    if (n > 0) queue.append(buf.copyOf(n))
                }
            } catch (_: Exception) {
            } finally {
                queue.eof = true
            }
        }.apply { name = "ftssh-upstream-reader"; isDaemon = true }.start()

        log("sesi lokal sid=$sid terhubung")
        var inflight: ByteArray? = null
        var inflightSeq = 0L
        var nextSeq = 1L
        var ackRecv = 0L
        var synDone = false
        var finSent = false
        var downExpected = 1L
        var downAck = 0L
        var iter = 0

        while (running && iter++ < 500_000) {
            var cmd = DnsCodec.CMD_DATA
            var seq: Long
            var data = ByteArray(0)
            var isFin = false
            when {
                !synDone -> { cmd = DnsCodec.CMD_SYN; seq = 0 }
                queue.eof && queue.available() == 0 && inflight == null && !finSent -> {
                    cmd = DnsCodec.CMD_FIN; seq = nextSeq; isFin = true
                }
                inflight != null -> { seq = inflightSeq; data = inflight }
                queue.available() > 0 -> {
                    inflight = queue.peek(UPSTREAM_CHUNK)
                    inflightSeq = nextSeq
                    seq = inflightSeq; data = inflight
                }
                else -> { cmd = DnsCodec.CMD_DATA; seq = ackRecv } // poll
            }

            val frame = query(sid, seq, downAck, cmd, data)
            if (frame.flags and FrameCodec.FLAG_RST != 0) {
                throw IOException("server menolak sesi (RST) — sesi mungkin kedaluwarsa, sambungkan ulang")
            }
            if (!synDone) {
                synDone = true
                onStatus("Tunnel tersambung (QType $qtypeName) — SSH di 127.0.0.1:$localPort")
                log("sid=$sid tunnel tersambung")
            }
            val inf = inflight
            if (inf != null && frame.ack >= inflightSeq) {
                queue.shift(inf.size)
                ackRecv = frame.ack
                nextSeq = inflightSeq + 1
                inflight = null
            } else if (frame.ack > ackRecv) {
                ackRecv = frame.ack
            }
            if (isFin && frame.ack >= seq) finSent = true

            var progressed = false
            if (frame.seq != 0L && frame.seq == downExpected && frame.data.isNotEmpty()) {
                local.getOutputStream().write(frame.data)
                local.getOutputStream().flush()
                downExpected++
                downAck = frame.seq
                progressed = true
            }

            if (frame.flags and FrameCodec.FLAG_EOF != 0) {
                try {
                    val pkt = DnsCodec.buildQuery(
                        random.nextInt(65536), domain, qtypeCode, sid,
                        ackRecv, downAck, DnsCodec.CMD_RST, ByteArray(0))
                    udp?.send(DatagramPacket(pkt, pkt.size))
                } catch (_: Exception) {}
                log("sid=$sid selesai (EOF dari server)")
                return
            }

            if (!progressed && frame.seq == 0L && inflight == null && queue.available() == 0) {
                Thread.sleep(60)
            }
        }
        throw IOException("batas iterasi sesi tercapai")
    }

    companion object {
        const val UPSTREAM_CHUNK = 90
    }
}

object TunnelState {
    @Volatile var status: String = "Berhenti"
    private val lines = ArrayDeque<String>()
    @Synchronized fun log(msg: String) {
        val ts = java.text.SimpleDateFormat("HH:mm:ss", Locale.ROOT)
            .format(java.util.Date())
        lines.addLast("[$ts] $msg")
        while (lines.size > 300) lines.removeFirst()
    }
    @Synchronized fun snapshot(): String = lines.joinToString("\n")
}

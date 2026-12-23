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
import java.util.concurrent.BlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Client tunnel APK.
 *
 * Dua mode, protokol sama dengan server Go & client desktop (PROTOCOL.md):
 * - "ssh": satu listener TCP lokal (127.0.0.1:port); stream diteruskan
 *   lewat DNS ke SSH server (port 22) di VPS. Aplikasi SSH diarahkan ke
 *   127.0.0.1:<port>.
 * - "vpn": paket IP dari perangkat TUN lokal (VpnService) diteruskan
 *   lewat DNS ke server, yang meneruskan ke internet lewat TUN+forwarding
 *   di VPS. Semua aplikasi langsung lewat VPN — tanpa aplikasi lain.
 *   Paket IP dibingkai [len:2 BE][paket] pada stream tunnel.
 *   Jawaban SYN VPN membawa IP virtual sesi (4 byte) pada data frame,
 *   dilaporkan lewat onAssignedIp.
 *
 * Bila token tunnel diisi, label sesi menjadi "sid-token"; server
 * menolak sesi yang tokennya tidak cocok.
 */
class TunnelClient(
    private val serverHostPort: String,
    private val domain: String,
    private val qtypeName: String,
    private val qtypeCode: Int,
    private val localPort: Int,
    private val mode: String = "ssh",
    private val token: String = "",
    private val packetIn: BlockingQueue<ByteArray>? = null,
    private val packetOut: BlockingQueue<ByteArray>? = null,
    private val onAssignedIp: ((String) -> Unit)? = null,
    private val protectSocket: ((DatagramSocket) -> Boolean)? = null,
    private val log: (String) -> Unit,
    private val onStatus: (String) -> Unit,
) {
    private val isVpn: Boolean get() = mode == "vpn"

    @Volatile private var running = true
    private var serverSocket: ServerSocket? = null
    private var udp: DatagramSocket? = null
    @Volatile private var currentLocal: Socket? = null
    @Volatile private var socketProtected = false
    @Volatile private var protectAttempts = 0
    private val random = SecureRandom()

    /** Mencoba protect socket UDP agar bypass TUN; diulang sampai berhasil. */
    fun tryProtect(reason: String) {
        if (socketProtected) return
        val sock = udp ?: return
        protectAttempts++
        val ok = try {
            protectSocket?.invoke(sock) ?: true
        } catch (e: Exception) {
            log("protect($reason) error: ${e.message}")
            false
        }
        if (ok) {
            socketProtected = true
            log("socket tunnel TER-PROTECT/bypass TUN ($reason, percobaan ke-$protectAttempts)")
        } else if (protectAttempts <= 3 || protectAttempts % 20 == 0) {
            log("protect socket gagal ($reason, percobaan $protectAttempts) — akan diulang")
        }
    }

    /** Dipanggil service setelah perangkat TUN berhasil dibuat. */
    fun onTunEstablished() {
        if (isVpn) tryProtect("TUN aktif")
    }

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
        udp = socket
        // Di mode VPN socket ini wajib bypass TUN, kalau tidak query
        // tunnel akan berputar ke dalam tunnel sendiri. protect() bisa
        // gagal di awal (layanan VPN belum ter-bind sistem), jadi dicoba
        // lagi sebelum query & sesudah TUN aktif sampai berhasil.
        if (isVpn) tryProtect("awal")
        socket.connect(addr, port)

        if (isVpn) {
            val pin = packetIn
            val pout = packetOut
            require(pin != null && pout != null) { "mode vpn butuh antrian paket (PacketIn/PacketOut)" }
            onStatus("VPN: menghubungi tunnel DNS $serverHostPort …")
            log("mode VPN -> DNS $serverHostPort domain=$domain qtype=$qtypeName")
            handlePacketSession(pin, pout)
            onStatus("Berhenti")
            return
        }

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

    private fun query(sidLabel: String, seq: Long, ack: Long, cmd: Int, data: ByteArray): Frame {
        var lastErr: Exception? = null
        repeat(5) {
            val id = random.nextInt(65536)
            val pkt = DnsCodec.buildQuery(id, domain, qtypeCode, sidLabel, seq, ack, cmd, data)
            val sock = udp ?: throw IOException("socket UDP tertutup")
            if (isVpn && !socketProtected) tryProtect("sebelum query")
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

    /** Mode SSH: producer membaca socket lokal, deliver menulis ke socket lokal. */
    private fun handleConn(local: Socket) {
        val produce: (ByteQueue) -> Unit = { queue ->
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
        }
        val deliver: (ByteArray) -> Unit = { b ->
            local.getOutputStream().write(b)
            local.getOutputStream().flush()
        }
        handleStream(produce, deliver)
    }

    /** Mode VPN: producer membingkai paket IP dari TUN, deliver memecah frame ke TUN. */
    private fun handlePacketSession(pin: BlockingQueue<ByteArray>, pout: BlockingQueue<ByteArray>) {
        val produce: (ByteQueue) -> Unit = { queue ->
            Thread {
                try {
                    while (running) {
                        val pkt = pin.poll(500, TimeUnit.MILLISECONDS) ?: continue
                        val frame = ByteArray(2 + pkt.size)
                        frame[0] = (pkt.size shr 8).toByte()
                        frame[1] = pkt.size.toByte()
                        pkt.copyInto(frame, 2)
                        queue.append(frame)
                    }
                } catch (_: InterruptedException) {
                } finally {
                    queue.eof = true
                }
            }.apply { name = "ftssh-tun-reader"; isDaemon = true }.start()
        }
        var reassembly = ByteArray(0)
        val deliver: (ByteArray) -> Unit = { b ->
            reassembly += b
            while (reassembly.size >= 2) {
                val n = ((reassembly[0].toInt() and 0xFF) shl 8) or (reassembly[1].toInt() and 0xFF)
                if (reassembly.size < 2 + n) break
                val pkt = reassembly.copyOfRange(2, 2 + n)
                reassembly = reassembly.copyOfRange(2 + n, reassembly.size)
                try {
                    pout.put(pkt)
                } catch (e: InterruptedException) {
                    throw IOException("antrian paket TUN terganggu")
                }
            }
        }
        handleStream(produce, deliver)
    }

    private fun handleStream(produce: (ByteQueue) -> Unit, deliver: (ByteArray) -> Unit) {
        val sid = randomSid()
        val sidLabel = if (token.isNotBlank()) "$sid-${token.trim().lowercase(Locale.ROOT)}" else sid
        val queue = ByteQueue()
        produce(queue)

        log("sesi tunnel sid=$sid mode=$mode")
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
                !synDone -> {
                    cmd = if (isVpn) DnsCodec.CMD_SYNVPN else DnsCodec.CMD_SYN
                    seq = 0
                }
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

            val frame = query(sidLabel, seq, downAck, cmd, data)
            if (frame.flags and FrameCodec.FLAG_RST != 0) {
                throw IOException("server menolak sesi (RST) — token salah atau sesi kedaluwarsa, sambungkan ulang")
            }
            if (!synDone) {
                synDone = true
                if (isVpn && frame.data.size == 4) {
                    val ip = frame.data.joinToString(".") { (it.toInt() and 0xFF).toString() }
                    onStatus("VPN aktif — IP virtual $ip (QType $qtypeName)")
                    log("sid=$sid tunnel VPN tersambung, IP=$ip")
                    onAssignedIp?.invoke(ip)
                } else {
                    onStatus("Tunnel tersambung (QType $qtypeName) — SSH di 127.0.0.1:$localPort")
                    log("sid=$sid tunnel tersambung")
                }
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
                deliver(frame.data)
                downExpected++
                downAck = frame.seq
                progressed = true
            }

            if (frame.flags and FrameCodec.FLAG_EOF != 0) {
                try {
                    val pkt = DnsCodec.buildQuery(
                        random.nextInt(65536), domain, qtypeCode, sidLabel,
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
        if (running) throw IOException("batas iterasi sesi tercapai")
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

package id.ftssh.tunnel

import java.io.ByteArrayOutputStream
import java.util.Locale

/** Frame tunnel: seq(4) + ack(4) + flags(1) + reserved(1) + datalen(2) + data. */
data class Frame(val seq: Long, val ack: Long, val flags: Int, val data: ByteArray)

object FrameCodec {
    const val FLAG_EOF = 1
    const val FLAG_RST = 2

    fun encode(seq: Long, ack: Long, flags: Int, data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        writeU32(out, seq)
        writeU32(out, ack)
        out.write(flags)
        out.write(0)
        writeU16(out, data.size)
        out.write(data)
        return out.toByteArray()
    }

    fun decode(b: ByteArray): Frame {
        require(b.size >= 12) { "frame terlalu pendek" }
        val seq = readU32(b, 0)
        val ack = readU32(b, 4)
        val flags = b[8].toInt() and 0xFF
        val len = readU16(b, 10)
        require(b.size >= 12 + len) { "frame terpotong" }
        return Frame(seq, ack, flags, b.copyOfRange(12, 12 + len))
    }

    fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v shr 8) and 0xFF); out.write(v and 0xFF)
    }
    fun writeU32(out: ByteArrayOutputStream, v: Long) {
        out.write(((v shr 24) and 0xFF).toInt())
        out.write(((v shr 16) and 0xFF).toInt())
        out.write(((v shr 8) and 0xFF).toInt())
        out.write((v and 0xFF).toInt())
    }
    fun readU16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
    fun readU32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFF) shl 24) or
            ((b[off + 1].toLong() and 0xFF) shl 16) or
            ((b[off + 2].toLong() and 0xFF) shl 8) or
            (b[off + 3].toLong() and 0xFF)
}

/** Base32hex (RFC 4648, tanpa padding) — sama dengan server Go. */
object Base32Hex {
    private const val ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUV"

    fun encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (byte in data) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(ALPHABET[(buffer shr bits) and 31])
            }
        }
        if (bits > 0) sb.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }

    fun decode(text: String): ByteArray {
        val out = ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (ch in text.uppercase(Locale.ROOT)) {
            val v = ALPHABET.indexOf(ch)
            require(v >= 0) { "karakter base32hex tidak valid: $ch" }
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.write((buffer shr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }
}

/**
 * Codec paket DNS + RDATA per QType.
 * Cerminan internal/codec Go: tipe spesifik di-decode sesuai wire format
 * aslinya; sisanya mode raw (RDATA = frame). Nama domain frame memakai
 * format d.<label base32hex>.<domain>.
 */
object DnsCodec {
    // Command client->server (label meta). 0=data/poll 1=SYN 2=FIN 3=RST
    const val CMD_DATA = 0
    const val CMD_SYN = 1
    const val CMD_FIN = 2
    const val CMD_RST = 3
    const val CMD_SYNVPN = 5 // SYN mode VPN: jawaban membawa IP virtual sesi

    fun buildQuery(
        id: Int, domain: String, qtype: Int, sid: String,
        seq: Long, ack: Long, cmd: Int, data: ByteArray,
    ): ByteArray {
        val labels = mutableListOf<String>()
        if (data.isEmpty()) {
            labels.add("x")
        } else {
            var enc = Base32Hex.encode(data).lowercase(Locale.ROOT)
            while (enc.length > 48) {
                labels.add(enc.substring(0, 48)); enc = enc.substring(48)
            }
            if (enc.isNotEmpty()) labels.add(enc)
        }
        labels.add(sid)
        labels.add(seq.toString())
        labels.add(ack.toString())
        labels.add(cmd.toString())
        labels.addAll(domain.trimEnd('.').lowercase(Locale.ROOT).split("."))
        val name = labels.joinToString(".")

        val out = ByteArrayOutputStream()
        FrameCodec.writeU16(out, id and 0xFFFF)
        FrameCodec.writeU16(out, 0x0100) // RD
        FrameCodec.writeU16(out, 1)      // QDCOUNT
        FrameCodec.writeU16(out, 0)      // ANCOUNT
        FrameCodec.writeU16(out, 0)      // NSCOUNT
        FrameCodec.writeU16(out, 1)      // ARCOUNT (EDNS OPT)
        writeName(out, name)
        FrameCodec.writeU16(out, qtype)
        FrameCodec.writeU16(out, 1) // IN
        // OPT pseudo-RR: root, type 41, class 4096, ttl 0, rdlen 0
        out.write(0)
        FrameCodec.writeU16(out, 41)
        FrameCodec.writeU16(out, 4096)
        FrameCodec.writeU16(out, 0); FrameCodec.writeU16(out, 0)
        FrameCodec.writeU16(out, 0)
        return out.toByteArray()
    }

    fun writeName(out: ByteArrayOutputStream, name: String) {
        if (name.isEmpty()) { out.write(0); return }
        for (label in name.split(".")) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
    }

    /** Mengurai nama wire (dengan kompresi) mulai offset. */
    fun decodeName(msg: ByteArray, startOff: Int): Pair<String, Int> {
        val labels = mutableListOf<String>()
        var off = startOff
        var next = -1
        var jumped = 0
        while (true) {
            require(off < msg.size) { "nama DNS terpotong" }
            val len = msg[off].toInt() and 0xFF
            when {
                len == 0 -> {
                    off++
                    if (next < 0) next = off
                    return labels.joinToString(".") to next
                }
                len and 0xC0 == 0xC0 -> {
                    require(off + 1 < msg.size) { "pointer DNS terpotong" }
                    val ptr = FrameCodec.readU16(msg, off) and 0x3FFF
                    if (next < 0) next = off + 2
                    off = ptr
                    require(++jumped <= 16) { "pointer DNS berantai" }
                }
                len and 0xC0 == 0 -> {
                    require(off + 1 + len <= msg.size) { "label DNS terpotong" }
                    labels.add(String(msg, off + 1, len, Charsets.US_ASCII).lowercase(Locale.ROOT))
                    off += 1 + len
                }
                else -> throw IllegalArgumentException("label DNS tidak valid")
            }
        }
    }

    private data class Answer(val type: Int, val rdataOff: Int, val rdataLen: Int)

    /**
     * Mengurai jawaban dan mengekstrak frame sesuai QType.
     * Mengembalikan Frame + rcode (0 = ok).
     */
    fun decodeResponse(msg: ByteArray, expectId: Int, qtype: Int, domain: String): Pair<Frame, Int> {
        require(msg.size >= 12) { "paket DNS terlalu pendek" }
        val id = FrameCodec.readU16(msg, 0)
        require(id == expectId) { "ID tidak cocok" }
        val flags = FrameCodec.readU16(msg, 2)
        val rcode = flags and 0xF
        if (rcode != 0) return Frame(0, 0, 0, ByteArray(0)) to rcode
        val qd = FrameCodec.readU16(msg, 4)
        val an = FrameCodec.readU16(msg, 6)
        var off = 12
        repeat(qd) {
            val (_, n) = decodeName(msg, off); off = n + 4
        }
        val answers = mutableListOf<Answer>()
        repeat(an) {
            val (_, n) = decodeName(msg, off); off = n
            require(off + 10 <= msg.size) { "RR terpotong" }
            val type = FrameCodec.readU16(msg, off)
            val rdlen = FrameCodec.readU16(msg, off + 8)
            answers.add(Answer(type, off + 10, rdlen))
            off += 10 + rdlen
        }
        val mine = answers.filter { it.type == qtype }
        require(mine.isNotEmpty()) { "tidak ada jawaban untuk QType ini" }
        val frameBytes = extractFrame(msg, qtype, mine, domain)
        return FrameCodec.decode(frameBytes) to 0
    }

    private fun concat(msg: ByteArray, answers: List<Answer>): ByteArray {
        val out = ByteArrayOutputStream()
        for (a in answers) out.write(msg, a.rdataOff, a.rdataLen)
        return out.toByteArray()
    }

    private fun readCharStrings(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var i = 0
        while (i < b.size) {
            val n = b[i].toInt() and 0xFF
            require(i + 1 + n <= b.size) { "character-string terpotong" }
            out.write(b, i + 1, n)
            i += 1 + n
        }
        return out.toByteArray()
    }

    private fun decodeDomainFrame(name: String, domain: String): ByteArray {
        val labels = name.lowercase(Locale.ROOT).trimEnd('.').split(".")
        val suffix = domain.trimEnd('.').lowercase(Locale.ROOT).split(".")
        require(labels.size > suffix.size + 1) { "nama domain frame terlalu pendek" }
        val body = labels.subList(0, labels.size - suffix.size)
        require(body[0] == "d") { "penanda nama domain frame hilang" }
        return Base32Hex.decode(body.subList(1, body.size).joinToString(""))
    }

    private fun nameAt(msg: ByteArray, answers: List<Answer>, skip: Int, domain: String): ByteArray {
        val a = answers.first()
        val (name, _) = decodeName(msg, a.rdataOff + skip)
        return decodeDomainFrame(name, domain)
    }

    private val domainTypes = setOf(5, 2, 12, 39, 7, 8, 9, 3, 4) // CNAME NS PTR DNAME MB MG MR MD MF

    private fun prefixLen(qtype: Int): Int = when (qtype) {
        44 -> 2          // SSHFP
        52, 53 -> 3      // TLSA, SMIMEA
        43, 59 -> 4      // DS, CDS
        48, 60 -> 4      // DNSKEY, CDNSKEY
        37 -> 5          // CERT
        45 -> 3          // IPSECKEY
        256 -> 4         // URI
        else -> 0
    }

    private fun extractFrame(msg: ByteArray, qtype: Int, answers: List<Answer>, domain: String): ByteArray {
        return when (qtype) {
            1, 28 -> concat(msg, answers) // A, AAAA: gabung semua RDATA
            16, 99, 258, 261 -> readCharStrings(concat(msg, answers)) // TXT SPF AVC RESINFO
            13 -> readCharStrings(msg.copyOfRange(answers[0].rdataOff, answers[0].rdataOff + answers[0].rdataLen)) // HINFO
            6, 14, 17 -> nameAt(msg, answers, 0, domain) // SOA MINFO RP (nama pertama)
            15, 36, 21, 18 -> nameAt(msg, answers, 2, domain) // MX KX RT AFSDB
            33 -> nameAt(msg, answers, 6, domain) // SRV
            35 -> { // NAPTR: skip order/pref + 3 character-string
                val a = answers.first()
                var off = a.rdataOff + 4
                repeat(3) {
                    val n = msg[off].toInt() and 0xFF
                    off += 1 + n
                }
                val (name, _) = decodeName(msg, off)
                decodeDomainFrame(name, domain)
            }
            64, 65 -> nameAt(msg, answers, 2, domain) // SVCB HTTPS
            257 -> { // CAA
                val a = answers.first()
                val raw = msg.copyOfRange(a.rdataOff, a.rdataOff + a.rdataLen)
                require(raw.size >= 2) { "CAA terpotong" }
                val off = 2 + (raw[1].toInt() and 0xFF)
                raw.copyOfRange(off, raw.size)
            }
            else -> when {
                qtype in domainTypes -> nameAt(msg, answers, 0, domain)
                prefixLen(qtype) > 0 -> {
                    val all = concat(msg, answers)
                    val p = prefixLen(qtype)
                    require(all.size >= p) { "jawaban biner terpotong" }
                    all.copyOfRange(p, all.size)
                }
                else -> concat(msg, answers) // raw
            }
        }
    }
}

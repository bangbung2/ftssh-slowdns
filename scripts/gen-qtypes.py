#!/usr/bin/env python3
"""Hasilkan qtypes.json + Android QTypes.kt dari satu katalog.

Kode QType diverifikasi ke registry IANA "DNS Parameters" (TM/RR Types).
Urutan mengikuti daftar yang diminta untuk fitur pilihan QType.
Tier:
  recommended - encoder spesifik & lazim dilewatkan resolver publik
  specific    - encoder RDATA spesifik (wire format sesuai tipe-nya)
  raw         - mode kompatibilitas RDATA=biner frame (perlu resolver langsung
                ke server tunnel, seperti mode SlowDNS pada umumnya)
  special     - tipe query khusus (AXFR/IXFR/ANY/dll); tetap bisa dipilih,
                server membalas dengan frame tunnel generik, bukan transfer zona
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent

ORDER = (
    "A SOA NS CNAME MR WKS MX MINFO RP NSAP KEY SIG TXT PX GPOS AAAA NXT EID "
    "ATMA LOC SRV MF NIMLOC MD RT PTR IPSECKEY DS NAPTR NULL RRSIG CERT MB "
    "DHCID X25 DNSKEY NINFO NSEC3 KX NSEC3PARAM AFSDB SMIMEA CDS CDNSKEY "
    "TALINK HIP SVCB ISDN SINK OPENPGPKEY NSEC HINFO APL A6 HHIT DNAME TLSA "
    "BRID ZONEMD MG CSYNC NSAP-PTR HTTPS L64 GID TSIG EUI64 NID MAILB UNECE "
    "RKEY SPF L32 DSYNC TKEY URI WALLET EUI48 ANY SSHFP CAA UNSPEC MAILA "
    "AMTRELAY CLA TA ISO RESINFO UINFO AVC DOA IPN UID LP DLV AXFR IXFR"
).split()

CODES = {
    "A": 1, "NS": 2, "MD": 3, "MF": 4, "CNAME": 5, "SOA": 6, "MB": 7,
    "MG": 8, "MR": 9, "NULL": 10, "WKS": 11, "PTR": 12, "HINFO": 13,
    "MINFO": 14, "MX": 15, "TXT": 16, "RP": 17, "AFSDB": 18, "X25": 19,
    "ISDN": 20, "RT": 21, "NSAP": 22, "NSAP-PTR": 23, "SIG": 24, "KEY": 25,
    "PX": 26, "GPOS": 27, "AAAA": 28, "LOC": 29, "NXT": 30, "EID": 31,
    "NIMLOC": 32, "SRV": 33, "ATMA": 34, "NAPTR": 35, "KX": 36, "CERT": 37,
    "A6": 38, "DNAME": 39, "SINK": 40, "APL": 42, "DS": 43, "SSHFP": 44,
    "IPSECKEY": 45, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "DHCID": 49,
    "NSEC3": 50, "NSEC3PARAM": 51, "TLSA": 52, "SMIMEA": 53, "HIP": 55,
    "NINFO": 56, "RKEY": 57, "TALINK": 58, "CDS": 59, "CDNSKEY": 60,
    "OPENPGPKEY": 61, "CSYNC": 62, "ZONEMD": 63, "SVCB": 64, "HTTPS": 65,
    "DSYNC": 66, "HHIT": 67, "BRID": 68, "UNECE": 69, "ISO": 70, "SPF": 99,
    "UINFO": 100, "UID": 101, "GID": 102, "UNSPEC": 103, "NID": 104,
    "L32": 105, "L64": 106, "LP": 107, "EUI48": 108, "EUI64": 109,
    "TKEY": 249, "TSIG": 250, "IXFR": 251, "AXFR": 252, "MAILB": 253,
    "MAILA": 254, "ANY": 255, "URI": 256, "CAA": 257, "AVC": 258,
    "DOA": 259, "AMTRELAY": 260, "RESINFO": 261, "WALLET": 262, "CLA": 263,
    "IPN": 264, "TA": 32768, "DLV": 32769,
}

RECOMMENDED = {"A", "AAAA", "TXT", "NULL", "MX", "CNAME", "NS", "PTR",
               "SRV", "SOA", "HTTPS", "SVCB"}
SPECIFIC = {
    "SPF", "CNAME", "NS", "PTR", "DNAME", "MB", "MG", "MR", "MD", "MF",
    "MINFO", "RP", "MX", "KX", "RT", "AFSDB", "SRV", "SOA", "NAPTR",
    "SVCB", "HTTPS", "HINFO", "CAA", "SSHFP", "TLSA", "SMIMEA", "DS",
    "CDS", "DNSKEY", "CDNSKEY", "CERT", "IPSECKEY", "OPENPGPKEY", "URI",
    "AVC", "RESINFO",
}
SPECIAL = {"AXFR", "IXFR", "ANY", "TSIG", "TKEY", "MAILB", "MAILA", "TA", "DLV"}


def tier(name):
    if name in RECOMMENDED:
        return "recommended"
    if name in SPECIAL:
        return "special"
    if name in SPECIFIC:
        return "specific"
    return "raw"


def main():
    missing = [n for n in ORDER if n not in CODES]
    assert not missing, missing
    assert len(ORDER) == len(set(ORDER)), "duplikat di ORDER"
    data = [{"name": n, "code": CODES[n], "tier": tier(n)} for n in ORDER]
    blob = json.dumps(data, indent=1) + "\n"
    (ROOT / "qtypes.json").write_text(blob)
    # Salinan untuk go:embed (pola embed tidak boleh memakai "..").
    (ROOT / "internal/qtype/qtypes.json").write_text(blob)

    lines = [
        "package id.ftssh.tunnel",
        "",
        "// Digenerate oleh scripts/gen-qtypes.py dari qtypes.json (kode IANA).",
        "// Jangan edit tangan: ubah katalog di gen-qtypes.py lalu jalankan ulang.",
        "",
        "data class QTypeInfo(val name: String, val code: Int, val tier: String)",
        "",
        "object QTypes {",
        "    val ALL: List<QTypeInfo> = listOf(",
    ]
    for d in data:
        lines.append(
            '        QTypeInfo("%s", %d, "%s"),' % (d["name"], d["code"], d["tier"]))
    lines += [
        "    )",
        "    val byName: Map<String, QTypeInfo> = ALL.associateBy { it.name }",
        "    fun code(name: String): Int = byName[name.uppercase()]?.code ?: 16",
        "    fun name(code: Int): String = ALL.firstOrNull { it.code == code }?.name ?: code.toString()",
        "}",
        "",
    ]
    out = ROOT / "android/app/src/main/java/id/ftssh/tunnel/QTypes.kt"
    out.write_text("\n".join(lines))
    print(f"{len(data)} qtypes -> qtypes.json, {out.name}")
    for t in ("recommended", "specific", "raw", "special"):
        print(f"  {t}: {sum(1 for d in data if d['tier'] == t)}")


if __name__ == "__main__":
    main()

// Package qtype adalah katalog QType untuk fitur pilihan QType.
//
// Sumber tunggalnya katalog di scripts/gen-qtypes.py, yang menghasilkan
// qtypes.json di root repo (dibaca panel) dan salinan persis di paket ini
// (dibaca lewat go:embed) plus QTypes.kt untuk APK (kode QType diverifikasi
// ke registry IANA "DNS Parameters"), supaya server, panel, dan APK selalu
// memakai daftar yang identik.
package qtype

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed qtypes.json
var rawJSON []byte

// Info satu QType.
type Info struct {
	Name string `json:"name"`
	Code uint16 `json:"code"`
	Tier string `json:"tier"` // recommended | specific | raw | special
}

var all []Info
var byName map[string]Info
var byCode map[uint16]Info

func init() {
	var list []Info
	if err := json.Unmarshal(rawJSON, &list); err != nil {
		panic("qtypes.json tidak valid: " + err.Error())
	}
	all = list
	byName = make(map[string]Info, len(list))
	byCode = make(map[uint16]Info, len(list))
	for _, it := range list {
		byName[strings.ToUpper(it.Name)] = it
		byCode[it.Code] = it
	}
}

// All mengembalikan seluruh katalog dalam urutan daftar (sesuai urutan
// yang diminta pengguna pada menu pilihan QType).
func All() []Info {
	out := make([]Info, len(all))
	copy(out, all)
	return out
}

// Lookup berdasarkan nama (tidak peka huruf besar/kecil).
func Lookup(name string) (Info, bool) {
	it, ok := byName[strings.ToUpper(strings.TrimSpace(name))]
	return it, ok
}

// Name mengembalikan nama dari kode, atau "" bila tidak dikenal.
func Name(code uint16) string {
	if it, ok := byCode[code]; ok {
		return it.Name
	}
	return ""
}

// Code mengembalikan kode dari nama; fallback TXT (16) bila tidak dikenal.
func Code(name string) uint16 {
	if it, ok := Lookup(name); ok {
		return it.Code
	}
	return 16
}

// ParseList mengubah "TXT,MX,A" (atau spasi) menjadi daftar unik kode.
// Nama/kode yang tidak dikenal dilewati.
func ParseList(s string) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\t' || r == '\n'
	}) {
		if it, ok := Lookup(f); ok && !seen[it.Code] {
			seen[it.Code] = true
			out = append(out, it.Code)
		}
	}
	return out
}

// JoinNames mengubah daftar kode menjadi string nama terurut sesuai katalog,
// misalnya "TXT,MX".
func JoinNames(codes []uint16) string {
	set := map[uint16]bool{}
	for _, c := range codes {
		set[c] = true
	}
	var names []string
	for _, it := range all {
		if set[it.Code] {
			names = append(names, it.Name)
		}
	}
	return strings.Join(names, ",")
}

// Recommended adalah daftar bawaan server bila tidak dikonfigurasi khusus.
func Recommended() []uint16 {
	var out []uint16
	for _, it := range all {
		if it.Tier == "recommended" {
			out = append(out, it.Code)
		}
	}
	return out
}

// ValidName melaporkan apakah nama ada di katalog.
func ValidName(name string) bool {
	_, ok := Lookup(name)
	return ok
}

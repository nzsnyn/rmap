# rmap — Rencana Proyek

> Network mapper ala nmap, 100% Rust. Library-first: CLI + crate yang bisa dipakai ulang.
> Status: draft perencanaan v0.1

---

## 1. Visi & Positioning

rmap adalah **engine network scanning modern yang ditulis penuh di Rust**, dengan kompatibilitas
terhadap data file milik Nmap (`nmap-service-probes`, `nmap-os-db`, `nmap-services`) sehingga
langsung mewarisi ekosistem fingerprint yang sudah matang, tanpa bergantung pada binary Nmap.

Yang membedakan dari proyek sebelumnya:

| Proyek | Apa yang dilakukan | Celah yang kita ambil |
|---|---|---|
| RustScan | Port scanner async cepat, lalu pipe ke Nmap | Tidak punya service/OS detection sendiri |
| Blackmap | SYN scanner + fingerprinting berbasis pnet | Klaim besar, kode kecil, kualitas perlu verifikasi |
| radar | Stateless masscan-like engine di Rust | Fokus sweep, bukan nmap-parity |
| nmaprs | Dialek CLI nmap + parser data nmap | Arsitektur belum library-first, dokumentasi/tests tipis |
| pistol | Parser nmap-service-probes & os-db di Rust | Bukan scanner lengkap |

**Diferensiasi rmap:** arsitektur crate yang bersih (setiap lapisan bisa dipakai sendiri),
test + fuzzing untuk setiap parser, benchmark terhadap masscan/zmap, dokumentasi desain (mdBook),
dan API library yang stabil — bukan sekadar binary.

---

## 2. Scope

### MVP (v0.1) — status jujur per item

Sudah ada di v0.1.1 (lihat [CHANGELOG](../CHANGELOG.md)):
- Target parsing: IP, CIDR, hostname (semua alamat A/AAAA di-scan; `-4`/`-6` menyaring)
- Port spec: `-p 22,80,443,1000-2000`, top-1000, `--top-ports N`, `-F`
- TCP connect scan (`-sT`) — jalan tanpa root, konkurensi dibatasi global
- Output: normal ala nmap, `-oN` lewat `-o`, JSON (`--output-json`, berskema), `-v`, `--reason`, `-q`

Belum ada (dipindah ke milestone berikutnya):
- Rentang IP dan file target (`-iL`), exclude (`--exclude`) → v0.2 (sudah ada)
- Host discovery: ARP (LAN, root), ICMP echo, TCP SYN/ACK ping, UDP ping; `-sn`, `-Pn` → M2
- TCP SYN scan (`-sS`) — raw socket, Linux → M1 (IPv4 dan IPv6 sudah ada di v0.2)
- UDP scan dasar (`-sU`) → M2
- Timing: `-T0..5`, `--min-rate`, `--max-rate`, retries → M2
- `-oX` (XML) sudah ada; `-oG` (grepable) → M2
- Service/version detection (`-sV`) dasar via `nmap-service-probes` → M3

### v0.2+
- OS detection (`-O`) dengan `nmap-os-db`
- FIN / NULL / Xmas / ACK scans
- IPv6
- Scripting engine (rmap-script)
- macOS & Windows (connect scan dulu; raw via Npcap nanti)
- Mode sweep stateless (masscan/zmap-like)
- TUI dan format output binary

### Non-goals (eksplisit)
- Bukan alat untuk scan tanpa izin. Default aman, disclaimer jelas, tidak ada target random.
- Tidak mengejar 100% NSE-compatible di awal.
- Tidak ada kode C selain libc/syscall.

---

## 3. Arsitektur Workspace

```
rmap/
├── Cargo.toml              # [workspace] members = crates/*
├── rust-toolchain.toml
├── crates/
│   ├── rmap/               # binary CLI (nama crate rmap, binary "rmap")
│   ├── rmap-core/          # domain types: Target, PortSpec, PortState, ScanResult, Timing
│   ├── rmap-packet/        # build & parse TCP/IP/UDP/ICMP, checksum (pure Rust)
│   ├── rmap-net/           # raw socket (libc), AF_PACKET, interface/route, BPF filter
│   ├── rmap-scan/          # engine: connect, syn, udp, discovery, fin/null/xmas/ack
│   ├── rmap-probe/         # -sV: parser nmap-service-probes, probe runner, matcher
│   ├── rmap-os/            # -O: parser nmap-os-db, 16 probes, scoring
│   ├── rmap-script/        # (nanti) scripting engine
│   └── rmap-output/        # normal, xml, json, grepable, binary
├── data/                   # data files nmap (script download, TIDAK di-bundle default)
├── tests/                  # integration test vs server lokal
├── benches/                # criterion
└── docs/                   # mdBook: design, rfcs/, architecture decisions
```

**Aturan dependensi antar crate:**
`rmap-core` tidak bergantung ke crate lain. `rmap-packet` hanya core. `rmap-net` hanya core.
`rmap-scan` = core + packet + net. `rmap-probe`/`rmap-os` = core + scan (dan net untuk probe).
`rmap-output` = core. `rmap` (CLI) = semua crate di atas lewat public API.

---

## 4. Model Data Inti (rmap-core)

```rust
pub enum PortState { Open, Closed, Filtered, Unfiltered, OpenFiltered, ClosedFiltered }
pub enum Protocol  { Tcp, Udp, Sctp, Ip /* proto scan nanti */ }
pub struct Port        { protocol: Protocol, number: u16 }
pub struct ScanTarget  { addr: IpAddr, /* + hostname opsional */ }
pub struct ScanResult  { target: IpAddr, port: Port, state: PortState, reason: Reason, service: Option<ServiceInfo> }
pub struct Timing      { min_rate: Option<u64>, max_rate: Option<u64>, timeout: Duration, retries: u8, template: TimingTemplate }
```

State nmap yang harus didukung: `open`, `closed`, `filtered`, `unfiltered`, `open|filtered`,
`closed|filtered`, plus `reason` (syn-ack, rst, no-response, arp-response, icmp-port-unreachable, ...)
supaya `--reason` dan XML kompatibel.

---

## 5. Desain Engine (bagian tersulit)

### 5.1 Dua mode engine
- **Stateful (default, akurasi):** ala `ultra_scan` nmap — tracking per probe, retransmisi,
  adaptive timing berdasarkan respons dan packet loss.
- **Stateless sweep (nanti, kecepatan):** ala masscan/zmap — source port + sequence number
  di-encode dari (dst_ip, dst_port) supaya reply bisa dicocokkan tanpa state besar; bisa jutaan pps.

rmap memakai **hybrid**: stateful untuk scan umum, sweep untuk rentang besar.

### 5.2 Reply matching
- Tabel `(dst_ip, dst_port, src_port, seq/ack) → probe_id`.
- Validasi seq/ack SYN-ACK terhadap probe yang dikirim. (Sudah: balasan harus meng-ack seq probe; satu port sumber per scan.)
- RST dari kernel: pakai `--defeat-rst-ratelimit` dan socket filter untuk membuang RST
  yang tidak relevan; jangan biarkan OS menjawab SYN-ACK kita dengan RST.
- Sumber port acak (source port randomization) untuk menghindari fingerprint scanner.

### 5.3 Packet layer (rmap-packet)
- Build: IPv4/IPv6 header, TCP (dengan options: MSS, SACK, Timestamp, Window scale, NOP),
  UDP, ICMP echo; checksum pseudo-header.
- Parse: zero-copy view atas buffer; toleran terhadap packet malformed (semua input dari jaringan
  adalah untrusted → fuzz).
- Opsi TCP dibutuhkan untuk OS detection (OPS probe) dan SYN scan yang realistis.

### 5.4 Net layer (rmap-net)
- Linux: `AF_INET` raw socket (SOCK_RAW) untuk kirim IPv4; `AF_PACKET` untuk receive + BPF filter
  `tcp or icmp or udp`; butuh `CAP_NET_RAW`/root.
- Interface & route detection dari `/proc/net/route` atau `getifaddrs`; pilih interface untuk AF_PACKET.
- ARP untuk discovery LAN.
- Fallback tanpa privilege: connect scan via tokio (tidak butuh raw socket).

### 5.5 Timing engine
- Token bucket rate limiter (`--min-rate`/`--max-rate`).
- Adaptive congestion window berdasarkan response rate, loss, dan timeout (pelajaran dari timing nmap).
- Retransmisi dengan backoff; deteksi "no response" → `filtered`.

### 5.6 UDP scan
- Kirim payload service-specific dari `nmap-service-probes` (per port) untuk memancing balasan.
- ICMP port-unreachable → closed; balasan UDP → open; timeout → open|filtered.
- Rate limit ICMP dari kernel diperhatikan (ICMP error sering di-throttle).

### 5.7 Host discovery
- ARP request untuk subnet lokal (paling akurat, butuh root).
- ICMP echo, TCP SYN ping (port 80/443), TCP ACK ping, UDP ping.
- Tanpa root: TCP connect ping fallback.

---

## 6. Service / Version Detection (rmap-probe)

- **Parser** `nmap-service-probes`: `Exclude`, `Probe TCP|UDP`, `match`, `softmatch`,
  `ports`, `sslports`, `rarity`, `totalwaitms`, `tcpwrappedms`.
- **Runner:** NULL probe dulu (banner grab), lalu probe yang terdaftar untuk port tersebut,
  TLS via rustls untuk `sslports`, softmatch membatasi probe berikutnya, timeout per probe.
- **Matcher:** regex ala PCRE2 dengan capture `$1..$9` → template `p/` (product), `v/` (version),
  `i/` (info), `o/` (OS), `d/` (device), `cpe:/`.
- **Regex compatibility:** Nmap memakai PCRE2 (backreference, modifier `i`, dll).
  Pilihan: crate `pcre2` (bind C library, kompatibel 100%) vs `fancy-regex` (pure Rust, lebih lambat,
  subset). Keputusan: default `fancy-regex`, feature `pcre2` untuk kompatibilitas penuh.
- Test corpus: pasangan request/response nyata per service (http, ssh, ftp, smtp, mysql, redis, dll).

---

## 7. OS Detection (rmap-os)

- 16 probe: `SEQ`, `OPS`, `ECN`, `T1-T7`, `U1`, `IE` dengan variasi flag, opsi TCP, dan field IP yang
  sengaja "aneh" (ambiguity RFC).
- Parser `nmap-os-db` + `MatchPoints` untuk bobot.
- Ekstraksi atribut fingerprint: `W O DF T TG CC Q S A F R U IPL UN RIPL RID RIPCK RUCK RUD RIP`.
- Matching: skor confidence = match points / possible points, urutkan kandidat teratas.
- Kondisi ideal: minimal 1 open + 1 closed port.

---

## 8. Output (rmap-output)

- **Normal:** mirip nmap (`PORT STATE SERVICE VERSION`, `Nmap done: ...` → diganti `rmap done:`).
- **XML:** struktur mirip nmap XML (`<nmaprun>`, `<host>`, `<port>`, `<service>`) supaya tool lain
  (metasploit, pentest report generator) bisa mengonsumsi hasilnya. Nama root tetap kompatibel,
  dokumentasikan perbedaannya.
- **JSON:** schema sendiri, stabil, versioned.
- **Grepable:** `-oG`.
- Semua format lewat satu trait `ScanOutput` supaya mudah ditambah.

---

## 9. Stack Teknologi

| Kebutuhan | Pilihan | Alasan |
|---|---|---|
| CLI | clap 4 (derive) | standar, docs lengkap |
| Async runtime | tokio | connect scan & probe I/O |
| Packet parse | etherparse | pure Rust, zero-copy |
| Packet build | rmap-packet sendiri | kontrol penuh + fuzzable |
| Socket | libc + socket2 | AF_PACKET, CAP_NET_RAW |
| Regex | fancy-regex (default), pcre2 (feature) | tradeoff pure-Rust vs kompatibilitas |
| TLS probe | rustls | pure Rust |
| Serialisasi | serde + quick-xml | XML output |
| Progress | indicatif | progress `-v` |
| Logging | tracing | debug/trace |
| Error | thiserror (lib) + anyhow (bin) | idiomatik |
| Snapshot test | insta | output stabil |
| Property test | proptest | parser robustness |
| Fuzzing | cargo-fuzz (libFuzzer) | parser packet & service-probes |
| Benchmark | criterion | regresi performa |

---

## 10. Testing & Kualitas

- **Unit test** per parser dengan fixture asli dari data nmap.
- **Integration test:** server TCP/UDP lokal di `127.0.0.1` → scan → bandingkan ekspektasi.
- **Differential test:** bandingkan output rmap vs nmap pada localhost dan `scanme.nmap.org`
  (host yang memang diizinkan untuk scan).
- **Fuzzing:** `rmap-packet` parser, `nmap-service-probes` parser, `nmap-os-db` parser.
- **Benchmark:** criterion untuk packet build/parse, throughput SYN scan, connect scan.
- **CI:** GitHub Actions matrix (ubuntu, macos, windows untuk connect-only);
  `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo doc`.
- **Kualitas repo:** README + screenshot demo, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY.md,
  issue templates, good-first-issue.

---

## 11. Roadmap Milestone

| Milestone | Isi | Estimasi (part-time) |
|---|---|---|
| M0 | Workspace skeleton, CLI parsing, target/port parsing, connect scan, output normal, CI, README, design doc, lisensi | 1–2 minggu |
| M1 | Raw SYN engine, reply matcher, retransmisi, timing dasar, benchmark. Dasar IPv4 sudah ada di v0.2 (`-sS` lewat raw IP socket); sisa: AF_PACKET/BPF, retransmisi, IPv6 | 3–4 minggu |
| M2 | Host discovery, UDP scan, XML/JSON output, parser nmap-services lengkap (tabel top-1000 sudah ada di M0) | 3–4 minggu |
| M3 | `-sV` service detection (subset), TLS probes | 4–6 minggu |
| M4 | `-O` OS detection + scoring | 3–5 minggu |
| M5 | Scripting engine (Lua via mlua ATAU Rust-native plugin) | 4–8 minggu |
| M6 | IPv6, Windows/macOS raw, mode sweep, fuzz hardening, v1.0 | berkelanjutan |

Total MVP realistis: **3–4 bulan part-time**. Parity penuh: 1.5–2 tahun.

---

## 12. Risiko & Mitigasi

| Risiko | Dampak | Mitigasi |
|---|---|---|
| Scope creep (nmap sangat besar) | proyek tidak selesai | MVP ketat, rilis bertahap, non-goals tertulis |
| Raw socket butuh root | fitur inti tidak jalan untuk user biasa | connect scan fallback, dokumentasi CAP_NET_RAW |
| Lisensi data file Nmap (NPSL) | legal | download saat runtime, jangan bundle default, dokumentasikan |
| Regex incompatibility | `-sV` salah deteksi | pcre2 feature flag + corpus test |
| RST rate limit kernel | akurasi SYN scan | `--defeat-rst-ratelimit`, socket filter |
| Duplikasi dengan nmaprs/Blackmap | kurang diferensiasi | fokus kualitas: arsitektur, docs, tests, fuzz, benchmark, API library |
| Blowup packet parser | crash (remote) | fuzzing wajib sebelum rilis |
| Misuse | reputasi/legal | disclaimer, hanya untuk authorized testing |

---

## 13. Keputusan Terbuka (butuh input)

1. **Nama crate:** `rmap` kemungkinan sudah dipakai di crates.io → cek nanti; alternatif
   binary `rmap` dengan crate `rmap-cli` / `rmap-scan`.
2. **Lisensi:** rekomendasi dual MIT/Apache-2.0 (standar ekosistem Rust).
3. **MVP scan pertama:** connect scan (aman semua OS, tanpa root) atau langsung SYN raw (Linux)?
   Rekomendasi: connect dulu, SYN di M1.
4. **Scripting:** NSE-compatible (Lua via mlua) atau Rust-native plugin? Rekomendasi: tunda, evaluasi di M5.
5. **Platform pertama:** Linux saja dulu? Rekomendasi: ya, Linux-first.

---

## 14. Etika & Legal

rmap hanya untuk pengujian terhadap sistem yang dimiliki atau diizinkan. Proyek akan menyertakan
disclaimer, rate default yang sopan, dan tidak ada fitur yang sengaja menyamarkan diri
(stealth tetap ada karena itu fitur scan standar, tapi dokumentasi mendorong authorized testing).
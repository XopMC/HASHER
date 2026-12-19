#!/bin/bash
# Сравнительный прогон C (HASHER) против Rust (HASHER-RUST).
# Метод: для каждого алгоритма калибруется rounds так, чтобы измерение
# длилось ~TARGET секунд на C-стороне; Rust прогоняется на тех же rounds.
# Прогоняется PAIRS чередующихся пар (C, Rust); в CSV пишется минимум
# времени по каждой стороне (минимум устойчив к разбросу частоты/шума).
# size фиксирован 1024 (как end-to-end).
# usage: run_compare.sh [target_secs] [pairs] [size]
set -u
TARGET=${1:-0.6}
PAIRS=${2:-3}
SIZE=${3:-1024}
HERE=$(cd "$(dirname "$0")" && pwd)
# C-версия по умолчанию ищется рядом (../../HASHER); пути переопределяются env.
C_BUILD=${C_BUILD:-$HERE/../../HASHER/tests/build/macos-arm64-release}
RUST_BIN=${RUST_BIN:-$HERE/../target/release}
OUT=${OUT:-$HERE/compare-micro.csv}

ALGS=(sha1 sha224 sha256 sha384 sha512 sha512/224 sha512/256 \
sha3-224 sha3-256 sha3-384 sha3-512 keccak-224 keccak-256 keccak-384 keccak-512 \
shake128 shake256 cshake128 cshake256 md2 md4 md5 rmd-128 rmd-160 rmd-256 rmd-320 \
blake2b blake2s blake3 xxh128 sm3 kmac128 kmac256 kmacxof128 kmacxof256 \
tuplehash128 tuplehash256 tuplehashxof128 tuplehashxof256 \
parallelhash128 parallelhash256 parallelhashxof128 parallelhashxof256 \
hmac-md5 hmac-sha1 hmac-sha224 hmac-sha256 hmac-sha384 hmac-sha512 \
evpkdf-md5 evpkdf-sha1 evpkdf-sha224 evpkdf-sha256 evpkdf-sha384 evpkdf-sha512 evpkdf-rmd160 evpkdf-keccak256 evpkdf-keccak512 \
pbkdf-md5 pbkdf-sha1 pbkdf-sha224 pbkdf-sha256 pbkdf-sha384 pbkdf-sha512 pbkdf-rmd160 pbkdf-keccak256 pbkdf-keccak512 \
pbkdf2-md5 pbkdf2-sha1 pbkdf2-sha224 pbkdf2-sha256 pbkdf2-sha384 pbkdf2-sha512 pbkdf2-rmd160 pbkdf2-keccak256 pbkdf2-keccak512 \
pbkdf2-hmac-md5 pbkdf2-hmac-sha1 pbkdf2-hmac-sha224 pbkdf2-hmac-sha256 pbkdf2-hmac-sha384 pbkdf2-hmac-sha512)

echo 'algorithm,size,rounds,c_seconds,rust_seconds,speedup_c_over_rust' > "$OUT"
for a in "${ALGS[@]}"; do
  # адаптивная калибровка: удваиваем rounds, пока проба на C не займёт >= 20 мс
  rounds=32
  while :; do
    cal=$("$C_BUILD/hasher_bench" "$a" "$SIZE" "$rounds")
    cs=$(awk -F, '{print $5}' <<<"$cal")
    if awk -v s="$cs" 'BEGIN{exit !(s>=0.02)}'; then break; fi
    if [ "$rounds" -ge 4194304 ]; then break; fi
    rounds=$((rounds*2))
  done
  rounds=$(awk -v t="$TARGET" -v s="$cs" -v r="$rounds" 'BEGIN{x=int(r*t/s+0.5); if(x<1)x=1; printf "%d", x}')
  cmin=""
  rmin=""
  for ((p=0; p<PAIRS; ++p)); do
    cl=$("$C_BUILD/hasher_bench" "$a" "$SIZE" "$rounds")
    rl=$("$RUST_BIN/hasher_bench" "$a" "$SIZE" "$rounds")
    csec=$(awk -F, '{print $5}' <<<"$cl")
    rsec=$(awk -F, '{print $5}' <<<"$rl")
    if [ -z "$cmin" ] || awk -v x="$csec" -v m="$cmin" 'BEGIN{exit !(x<m)}'; then cmin=$csec; fi
    if [ -z "$rmin" ] || awk -v x="$rsec" -v m="$rmin" 'BEGIN{exit !(x<m)}'; then rmin=$rsec; fi
  done
  sp=$(awk -v c="$cmin" -v r="$rmin" 'BEGIN{printf "%.3f", c/r}')
  echo "$a,$SIZE,$rounds,$cmin,$rmin,$sp" >> "$OUT"
  printf '%-20s rounds=%-10s C=%s Rust=%s speedup(C/Rust)=%s\n' "$a" "$rounds" "$cmin" "$rmin" "$sp"
done
echo "csv -> $OUT"

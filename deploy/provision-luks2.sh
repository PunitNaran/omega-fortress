#!/usr/bin/env bash
# L9 at-rest: LUKS2 with a DETACHED HEADER.
#
# The LUKS2 header (key slots + key-derivation material) lives on its own
# small partition, separate from the data volume. On a confirmed tamper event
# omega-tamperd wipes *the header only* (blkdiscard), destroying every key
# slot. The raw data blocks remain on disk but are cryptographically
# unrecoverable — the mapping from key to data is gone. That is the whole
# point of a detached header on a physical vault: you never have to (and
# can't) shred the data itself, you just kill the keys.
#
# Opt-in and idempotent: it no-ops unless LUKS_DATA_DEV and LUKS_HEADER_DEV
# are both set, and it skips an already-formatted data device.
set -euo pipefail

DATA="${LUKS_DATA_DEV:?set LUKS_DATA_DEV (e.g. /dev/nvme0n1p3)}"
HEADER="${LUKS_HEADER_DEV:?set LUKS_HEADER_DEV (e.g. /dev/nvme0n1p4)}"
NAME="${LUKS_NAME:-omegavault}"
KEYFILE="${LUKS_KEYFILE:-/var/lib/omegavault/seal.key}"
CIPHER="${LUKS_CIPHER:-aes-256-xts-plain64}"
PBKDF="${LUKS_PBKDF:-pbkdf2}"
HASH="${LUKS_HASH:-sha256}"

command -v cryptsetup >/dev/null 2>&1 || { echo "need cryptsetup (package: cryptsetup)"; exit 1; }

# Idempotent: a data dev already carrying a LUKS2 signature is left alone.
if blkid -s TYPE -o value "$DATA" 2>/dev/null | grep -qi '^crypto_LUKS$'; then
  echo "data dev $DATA already LUKS — skipping luksFormat (idempotent)"; exit 0
fi

# Keyfile is the detached-header seed; 64 random bytes, 0400, root-only.
mkdir -p "$(dirname "$KEYFILE")"
if [[ ! -f "$KEYFILE" ]]; then
  head -c 64 /dev/urandom > "$KEYFILE"
  chmod 0400 "$KEYFILE"
  chown root:omegavault "$KEYFILE" 2>/dev/null || true
fi

echo "LUKS2 detached header:"
echo "  data   = $DATA"
echo "  header = $HEADER  (tamper wipe target)"
echo "  cipher = $CIPHER  pbkdf2=$PBKDF  hash=$HASH"

cryptsetup luksFormat \
  --type luks2 \
  --header "$HEADER" \
  --key-slot 1 \
  --pbkdf "$PBKDF" \
  --hash "$HASH" \
  --cipher "$CIPHER" \
  --key-file "$KEYFILE" \
  "$DATA"

cryptsetup open --header "$HEADER" --key-file "$KEYFILE" "$DATA" "$NAME"

if ! blkid -s TYPE -o value "/dev/mapper/$NAME" 2>/dev/null | grep -qi xfs; then
  mkfs.xfs -f "/dev/mapper/$NAME"
fi

mkdir -p /mnt/omegavault
echo "done: mapper /dev/mapper/$NAME ready; mount target /mnt/omegavault"

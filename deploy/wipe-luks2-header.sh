#!/usr/bin/env bash
# L9 tamper response: DESTROY the detached LUKS2 header.
#
# omega-tamperd calls this after a confirmed physical breach (case-open,
# piezo, or Hall sensor). It discards the header partition, so every key
# slot + the key-derivation setup is erased. The data volume is left intact
# on disk — its blocks are still there, but with the header gone they are
# unrecoverable (no slot maps to the master key, and the header also holds
# the PBKDF salt/iterations). Data is NOT shredded, so the wipe is fast and
# doesn't wear the media.
#
# Requires the header partition to be idle (luksClose first, or the mapper
# already down). Idempotent: a blank header is a no-op.
set -euo pipefail

HEADER="${LUKS_HEADER_DEV:?set LUKKS_HEADER_DEV (e.g. /dev/nvme0n1p4)}"
NAME="${LUKS_NAME:-omegavault}"

command -v blkdiscard >/dev/null 2>&1 || { echo "need blkdiscard (package: e2fsprogs)"; exit 1; }

# If the volume is open, close it so the header can be discarded.
if [[ -e "/dev/mapper/$NAME" ]]; then
  cryptsetup close "$NAME" 2>/dev/null || true
fi

# A LUKS2 signature at the front of the header means slots are present.
if blkid -s TYPE -o value "$HEADER" 2>/dev/null | grep -qi '^crypto_LUKS$'; then
  echo "discarding LUKS2 header $HEADER (all key slots destroyed)"
  blkdiscard "$HEADER"
else
  echo "header $HEADER already blank — nothing to wipe (idempotent)"
fi

#!/usr/bin/env bash
# ./flash.sh <dry|backup|flash|restore> [work dir]
# Environment: QDL (default: qdl), PROG (default: <work dir>/flash/prog_emmc_firehose_8974.mbn), BACKUP (default: backup/emmc.img)
# The phone must be in EDL mode, USB id 05c6:9008.
set -euo pipefail
cd "$(dirname "$0")"
F=${2:-work}/flash; QDL=${QDL:-qdl}; PROG=${PROG:-$F/prog_emmc_firehose_8974.mbn}; B=${BACKUP:-backup/emmc.img}
N=30777344   # sectors of the 16 GB eMMC this was built and tested on
okbak() { [ -f "$B" ] && [ "$(stat -c %s "$B")" = $((N*512)) ] && [ "$(dd if="$B" bs=512 skip=1 count=1 status=none | head -c 8)" = "EFI PART" ] && [ -f "$B.sha256" ]; }
ask() { read -r -p "$1 Type $2: " c; [ "$c" = "$2" ] || { echo Cancelled.; exit 1; }; }
[ -f "$PROG" ] || { echo "Missing $PROG: copy it from the Mi 4 Windows 10 Mobile package"; exit 1; }
case "${1:-}" in
  dry) "$QDL" --dry-run -s emmc -i "$F" "$PROG" "$F/rawprogram0.xml" ;;
  backup)   # only reads the phone
    [ -e "$B" ] && { echo "$B already exists"; exit 1; }
    mkdir -p "$(dirname "$B")"; "$QDL" -R -s emmc "$PROG" read 0/0+$N "$B"; sha256sum "$B" > "$B.sha256"
    okbak && echo "Backup done. It holds your personal data and IMEI: never share it." ;;
  flash)
    okbak || { echo "No valid full backup. Run: $0 backup"; exit 1; }
    ask "This ERASES Windows/Android and your data on the phone." FLASH
    "$QDL" -R -s emmc -i "$F" "$PROG" "$F/rawprogram0.xml"
    mapfile -t S < <(grep -oP 'file_sector_offset="\K\d+' "$F/rawprogram0.xml"); mapfile -t K < <(grep -oP 'num_partition_sectors="\K\d+' "$F/rawprogram0.xml")
    T=$(mktemp -d -p "$F"); trap 'rm -rf "$T"' EXIT; A=(); for i in "${!S[@]}"; do A+=(read "0/${S[i]}+${K[i]}" "$T/$i"); done
    "$QDL" -R -s emmc "$PROG" "${A[@]}"
    for i in "${!S[@]}"; do cmp "$T/$i" <(dd if="$F/wp81mi4.img" bs=1M iflag=skip_bytes,count_bytes skip=$((S[i]*512)) count=$((K[i]*512)) status=none) || { echo "Read-back differs in segment $i. The phone is still in EDL: flash again or restore."; exit 1; }; done
    echo "Read-back matches ${#S[@]}/${#S[@]} segments"; "$QDL" -s emmc "$PROG" reset ;;
  restore)
    okbak || { echo "No valid backup"; exit 1; }
    sha256sum -c "$B.sha256"; ask "This writes the whole backup back to the phone." RESTORE
    "$QDL" -s emmc "$PROG" write 0/0+$N "$B" ;;
  *) sed -n 2,4p "$0"; exit 1 ;;
esac

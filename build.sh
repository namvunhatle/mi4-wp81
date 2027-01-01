#!/usr/bin/env bash
# ./build.sh <Mi 4 Windows 10 Mobile 10586.63 FFU> <Lumia 930 WP8.1 FFU> [work dir]
# Builds work/flash/ from the two ROMs. No root needed. Does not touch the phone.
# Environment: UNLOCK=<folder with the XaploadUnlocker .reg files> also builds in the interop unlock (see README)
# MI4_FHD=1 selects the experimental Mi 4 button and display profile.
set -euo pipefail
[ $# -ge 2 ] || { sed -n 2,4p "$0"; exit 1; }
W10=$(realpath "$1"); WP=$(realpath "$2"); S=$(dirname "$(realpath "$0")")/scripts; W=${3:-work}; U=${UNLOCK:+$(realpath "$UNLOCK")}
for c in ntfs-3g ntfsfix mcopy mdel fsck.fat unshare python3 sha1sum; do command -v $c >/dev/null || { echo "missing tool: $c"; exit 1; }; done
python3 -c 'import hivex' || { echo "missing: Python bindings of hivex"; exit 1; }
[ "$(sha1sum < "$WP" | cut -c1-40)" = 0519528ec2a9757f54946858afa3d2f248a60a41 ] || { echo "Not the tested Lumia 930 FFU (see README)"; exit 1; }
[ "$(sha1sum < "$W10" | cut -c1-40)" = 22a175b4e6a48edd32b70e0f8ab06ee81d78805b ] || { echo "Not the tested Mi 4 FFU (see README)"; exit 1; }
[ -z "$U" ] || python3 "$S/unlock.py" "$U" --check
mkdir -p "$W"; cd "$W"; [ -e hybrid ] && { echo "$W already holds a build; use another folder"; exit 1; }
mkdir hybrid flash boot mnt mnt/a mnt/b; ln -s "$WP" wp81.ffu
P="python3 -I"
echo "== 1/6 unpack"; $P "$S/ffu2img.py" "$W10" win10.img 10737418240 >/dev/null
$P "$S/tree.py" win10.img t10 & a=$!; $P "$S/tree.py" wp81.ffu t81 & b=$!; $P "$S/dump.py" win10.img MainOS main10.ntfs & c=$!; $P "$S/dump.py" wp81.ffu MainOS hybrid/main.ntfs & d=$!
$P "$S/dump.py" wp81.ffu Data data81.ntfs & e=$!; $P "$S/dump.py" wp81.ffu EFIESP hybrid/efiesp.fat & f=$!; $P "$S/fatx.py" win10.img EFIESP boot/w10 & g=$!
for j in $a $b $c $d $e $f $g; do wait $j; done
echo "== 2/6 find the Mi 4 vendor files"; $P "$S/owner.py"
echo "== 3/6 registry"; python3 "$S/mkreg.py"; [ -z "$U" ] || python3 "$S/unlock.py" "$U"; $P "$S/regcheck.py"
echo "== 4/6 system partition"
$P "$S/fsdeep.py" hybrid/main.ntfs data81.ntfs      # the journal may only be cleared if the source is consistent
ntfsfix -d hybrid/main.ntfs >/dev/null
export S; unshare -Urm --propagation private bash -c '
  set -e; ntfs-3g -o ro main10.ntfs mnt/a 2>/dev/null; ntfs-3g -o rw hybrid/main.ntfs mnt/b
  r=0; python3 "$S/mkmain.py" mnt/a mnt/b || r=1; umount mnt/b; umount mnt/a; exit $r'
while pgrep -f "ntfs-3g .*hybrid/main.ntfs" >/dev/null; do sleep 0.2; done
echo "== 5/6 boot partition"   # battery data must be the Mi 4 one: the Lumia file describes a Nokia battery
export MTOOLS_SKIP_CHECK=1
for f in battery.json PmicBattChg.cfg UefiChargerConf.bin BATTERY.PROVISION batt_soc100_950mA.efi; do mdel -i hybrid/efiesp.fat "::/$f"; done
mcopy -i hybrid/efiesp.fat boot/w10/BATTERY.PROVISION boot/w10/batt_soc100_950mA.efi boot/w10/STARTUP.NSH ::/
mcopy -i hybrid/efiesp.fat ::/BATTERY.PROVISION - | cmp - boot/w10/BATTERY.PROVISION
fsck.fat -n hybrid/efiesp.fat > boot/fsck.log && r=0 || r=$?
tail -1 boot/fsck.log   # the Lumia image has its volume label only in the root folder: that one remark is fine
[ $r = 0 ] || { [ $r = 1 ] && ! grep -vE '^fsck\.fat |^There is no label in boot sector|Auto-copying volume label|^Leaving filesystem unchanged|clusters$|^$' boot/fsck.log; } || { echo "EFIESP check failed"; exit 1; }
echo "== 6/6 flash image and checks"; $P "$S/mkflash.py"
$P "$S/fsdeep.py" hybrid/main.ntfs; $P "$S/cmpfiles.py" hybrid/main.ntfs
echo "Done: $PWD/flash"

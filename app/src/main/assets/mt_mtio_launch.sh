#!/system/bin/sh
# Start mtio in a private mount namespace. /system/bin/sh is wrapped only
# there. If the private mount cannot be made, mtio does not start.
BASE=/data/adb/tianguafangge
GATE=$BASE/sh.gate
REAL=$BASE/real/sh
CMD=$1

if [ ! -x "$REAL" ] || [ ! -s "$GATE" ] || [ -z "$CMD" ]; then
    exit 126
fi

BB=""
for p in /sbin/.magisk/busybox /debug_ramdisk/.magisk/busybox /data/adb/magisk/busybox; do
    if [ -x "$p" ]; then
        BB=$p
        break
    fi
done
if [ -z "$BB" ]; then
    exit 126
fi

exec "$BB" unshare -m "$BB" sh -c '
    mount --make-rslave / 2>/dev/null || mount --make-private / 2>/dev/null || exit 126
    mount --bind "$1" /system/bin/sh || exit 126
    exec "$2" -c "$3"
' dummy "$GATE" "$REAL" "$CMD"

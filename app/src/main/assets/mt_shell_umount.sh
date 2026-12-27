#!/system/bin/sh
# Remove the init-namespace su bind. Heartbeat is deleted first so a wrapper
# that is still mounted execs the real su instead of waiting.
IPC=/data/local/tmp/tianguafangge
MARK=$IPC/su.path
rm -f "$IPC/heartbeat"
SU_PATH=""
LINK_TEXT=""
if [ -f "$MARK" ]; then
    exec 3< "$MARK"
    read -r SU_PATH <&3
    read -r LINK_TEXT <&3
    exec 3<&-
fi
BB=""
MP=""
if command -v magisk >/dev/null 2>&1; then
    MP=$(magisk --path 2>/dev/null)
fi
for p in ${MP:+$MP/.magisk/busybox} /sbin/.magisk/busybox /debug_ramdisk/.magisk/busybox /data/adb/magisk/busybox; do
    if [ -x "$p" ]; then
        BB=$p
        break
    fi
done
if [ -n "$SU_PATH" ]; then
    my_ns=$(readlink /proc/self/ns/mnt 2>/dev/null)
    init_ns=$(readlink /proc/1/ns/mnt 2>/dev/null)
    if [ -n "$my_ns" ] && [ "$my_ns" = "$init_ns" ]; then
        umount "$SU_PATH" 2>/dev/null
        umount "$SU_PATH" 2>/dev/null
    fi
    if [ -n "$BB" ]; then
        "$BB" nsenter -t 1 -m -- "$BB" umount "$SU_PATH" 2>/dev/null
        "$BB" nsenter -t 1 -m -- "$BB" umount "$SU_PATH" 2>/dev/null
    fi
fi
if [ -n "$SU_PATH" ] && [ -f "$SU_PATH" ]; then
    exec 3< "$SU_PATH"
    read -r _ <&3
    read -r line <&3
    case $line in
        *tianguafangge-su-gate*)
            echo "STILL $SU_PATH"
            ;;
        *)
            if [ -n "$LINK_TEXT" ] && [ ! -L "$SU_PATH" ]; then
                rm -f "$SU_PATH"
                ln -s "$LINK_TEXT" "$SU_PATH"
            fi
            echo "CLEAR $SU_PATH"
            ;;
    esac
else
    echo "CLEAR"
fi
for dir in /proc/[0-9]*; do
    pid=${dir##*/}
    case $pid in
        *[!0-9]*) continue ;;
    esac
    cmd=$(tr '\0' ' ' < "$dir/cmdline" 2>/dev/null) || continue
    case $cmd in
        *mtio\ daemon*)
            kill -KILL "$pid" 2>/dev/null
            ;;
    esac
done
umount /data/adb/tianguafangge/real/sh 2>/dev/null
true

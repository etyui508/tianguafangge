#!/system/bin/sh
# tianguafangge-su-gate
# gate-body-1
# gate-mtio-1
# Bind-mounted over the su name only. REAL is a symlink whose basename is su
# and whose target is the untouched magisk binary, so the exec keeps that
# binary's SELinux type. A copied su.bin labeled rootfs is not used.
# The script file is read here, as the caller, before exec. A later root
# shell in the global mount namespace often cannot see /sdcard.
REAL="__REAL_SU__"
IPC=/data/local/tmp/tianguafangge
GATE=$IPC/gate
BEAT=$IPC/heartbeat

if [ ! -x "$REAL" ]; then
    exit 127
fi

tool() {
    if [ -x "/system/bin/$1" ]; then
        printf '/system/bin/%s' "$1"
    else
        printf '%s' "$1"
    fi
}

cmd=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "-c" ]; then
        cmd=$arg
        prev=""
        continue
    fi
    case $arg in
        -c)
            prev=-c
            ;;
    esac
done

case $cmd in
    *tianguafangge-internal*|*/data/adb/tianguafangge/*|*/data/local/tmp/tianguafangge*)
        exec "$REAL" "$@"
        ;;
esac

# MT runs scripts from its already-root mtio daemon, not from later su -c.
# Launch that daemon in a private mount namespace whose /system/bin/sh is
# our gate. The system shell stays untouched. Refuse to start it unwrapped.
hit=0
case $cmd in
    *mtio*) hit=1 ;;
esac
case " $* " in
    *mtio*) hit=1 ;;
esac
case $cmd in
    *mtio.launch*|*runmtio*) hit=0 ;;
esac
if [ "$hit" -eq 1 ]; then
    BASE=/data/adb/tianguafangge
    esc=$(printf '%s' "$cmd" | sed "s/'/'\\\\''/g")
    n=0
    dir=$BASE/argv.$$
    rm -rf "$dir"
    mkdir -p "$dir" || exit 126
    for arg in "$@"; do
        printf '%s' "$arg" > "$dir/$n" || exit 126
        n=$((n + 1))
    done
    script=$BASE/runmtio.$$.sh
    {
        printf '%s\n' '#!/system/bin/sh'
        printf '%s\n' "exec $BASE/mtio.launch '$esc'"
    } > "$script" || exit 126
    chmod 755 "$script" 2>/dev/null
    set --
    prev=""
    replaced=0
    i=0
    while [ "$i" -lt "$n" ]; do
        arg=$(cat "$dir/$i") || exit 126
        i=$((i + 1))
        if [ "$prev" = "-c" ]; then
            set -- "$@" "$script"
            prev=""
            replaced=1
            continue
        fi
        case $arg in
            -c)
                prev=-c
                set -- "$@" -c
                ;;
            *)
                set -- "$@" "$arg"
                ;;
        esac
    done
    rm -rf "$dir"
    if [ "$replaced" -eq 0 ]; then
        set -- "$@" -c "$script"
    fi
    exec "$REAL" "$@"
fi

need=0
nl='
'
case $cmd in
    *"$nl"*)
        need=1
        ;;
esac

FLAT=$(printf '%s' "$cmd" | "$(tool tr)" -d "\"'")
case $FLAT in
    *sh\ /sdcard/*|*sh\ /storage/*|*bash\ /sdcard/*|*bash\ /storage/*|*source\ /sdcard/*|*source\ /storage/*|*sh\ /mnt/*|*sh\ /data/media/*|*sh\ /tmp/*|*sh\ /data/user/*|*sh\ /data/data/*|.\ /sdcard/*|.\ /storage/*)
        need=1
        ;;
    /sdcard/*|/storage/*|/mnt/sdcard/*|/mnt/runtime/*|/data/media/*|/tmp/*|/data/user/*|/data/data/*)
        need=1
        ;;
    *'rm -rf /'*|*'rm -fr /'*|*'rm -r /'*|*'dd if='*|*'dd of=/dev/'*|*'blkdiscard '*|*'mkfs'*)
        need=1
        ;;
esac
case $FLAT in
    /data/local/tmp/tgfg-*|/data/local/tmp/tianguafangge/*)
        need=0
        ;;
esac

if [ "$need" -eq 0 ]; then
    exec "$REAL" "$@"
fi

DATE=$(tool date)
CAT=$(tool cat)
now=$("$DATE" +%s 2>/dev/null) || exec "$REAL" "$@"
beat=$("$CAT" "$BEAT" 2>/dev/null) || beat=0
case $beat in
    "" | *[!0-9]*)
        exec "$REAL" "$@"
        ;;
esac
case $now in
    "" | *[!0-9]*)
        exec "$REAL" "$@"
        ;;
esac
if [ "$beat" -lt $((now - 3)) ]; then
    exec "$REAL" "$@"
fi
if [ ! -d "$GATE" ]; then
    exec "$REAL" "$@"
fi

OD=$(tool od)
TR=$(tool tr)
SLEEP=$(tool sleep)
token=$("$OD" -An -N8 -tx1 /dev/urandom 2>/dev/null | "$TR" -d ' \n')
case $token in
    "" | *[!0-9A-Fa-f]*)
        token=$now$$
        ;;
esac

umask 077
req=$GATE/$$.req
ver=$GATE/$$.verdict
body=$GATE/$$.body
rm -f "$ver" "$body"
kind=inline
subject=-
for word in $FLAT; do
    case $word in
        /data/local/tmp/tgfg-*|/data/local/tmp/tianguafangge/*)
            ;;
        /sdcard/*|/storage/*|/mnt/sdcard/*|/mnt/runtime/*|/data/media/*|/tmp/*|/data/user/*|/data/data/*)
            kind=file
            subject=$word
            break
            ;;
    esac
done
# 20 MiB + 1 so the app can still reject an oversized script.
if [ "$kind" = file ] && [ -f "$subject" ] && [ -r "$subject" ]; then
    HEAD=$(tool head)
    if ! "$HEAD" -c 20971521 "$subject" > "$body" 2>/dev/null; then
        rm -f "$body"
    fi
fi
printf '%s\n' "$token" "$kind" "$subject" "$cmd" > "$req" || {
    rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
    exec "$REAL" "$@"
}

i=0
while [ "$i" -lt 180 ]; do
    now=$("$DATE" +%s 2>/dev/null) || {
        rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
        exec "$REAL" "$@"
    }
    beat=$("$CAT" "$BEAT" 2>/dev/null) || beat=0
    case $beat in
        "" | *[!0-9]*)
            rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
            exec "$REAL" "$@"
            ;;
    esac
    if [ "$beat" -lt $((now - 3)) ]; then
        rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
        exec "$REAL" "$@"
    fi
    if [ -r "$ver" ]; then
        line=$("$CAT" "$ver" 2>/dev/null)
        case $line in
            "ALLOW $token")
                rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
                exec "$REAL" "$@"
                ;;
            "DENY $token")
                rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
                exit 126
                ;;
        esac
    fi
    "$SLEEP" 1
    i=$((i + 1))
done
rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
exit 126

#!/__REAL_SH__
# tianguafangge-sh-gate
# gate-sh-1
# Bound over /system/bin/sh only inside mtio's private mount namespace.
# The system-wide /system/bin/sh is never replaced. Fail closed: a missed
# verdict does not run the command.
REAL="__REAL_SH__"
IPC=/data/local/tmp/tianguafangge
GATE=$IPC/gate
BEAT=$IPC/heartbeat

if [ ! -x "$REAL" ]; then
    exit 126
fi

tool() {
    if [ -x "/system/bin/$1" ]; then
        printf '/system/bin/%s' "$1"
    else
        printf '%s' "$1"
    fi
}

suspicious() {
    text=$1
    nl='
'
    case $text in
        *"$nl"*|*.sh*|*.bash*)
            return 0
            ;;
        *sh\ /sdcard/*|*sh\ /storage/*|*sh\ /mnt/*|*sh\ /data/*|*sh\ /tmp/*|.\ /sdcard/*|.\ /storage/*)
            return 0
            ;;
        /sdcard/*|/storage/*|/mnt/*|/data/media/*|/data/user/*|/data/data/*|/tmp/*)
            return 0
            ;;
        *'rm -rf /'*|*'rm -fr /'*|*'rm -r /'*|*'dd if='*|*'dd of=/dev/'*|*'blkdiscard '*|*'mkfs'*|*'chmod 777 /system'*|*'chmod 777 /data'*|*'setprop ro.secure'*|*'reboot'*)
            return 0
            ;;
    esac
    return 1
}

hold() {
    cmd=$1
    kind=$2
    subject=$3
    DATE=$(tool date)
    CAT=$(tool cat)
    now=$("$DATE" +%s 2>/dev/null) || return 1
    beat=$("$CAT" "$BEAT" 2>/dev/null) || beat=0
    case $beat in
        ""|*[!0-9]*) return 1 ;;
    esac
    case $now in
        ""|*[!0-9]*) return 1 ;;
    esac
    if [ "$beat" -lt $((now - 3)) ]; then
        return 1
    fi
    if [ ! -d "$GATE" ]; then
        return 1
    fi
    OD=$(tool od)
    TR=$(tool tr)
    SLEEP=$(tool sleep)
    token=$("$OD" -An -N8 -tx1 /dev/urandom 2>/dev/null | "$TR" -d ' \n')
    case $token in
        ""|*[!0-9A-Fa-f]*) token=$now$$ ;;
    esac
    umask 077
    req=$GATE/$$.req
    ver=$GATE/$$.verdict
    body=$GATE/$$.body
    rm -f "$ver"
    if [ "$kind" = file ] && [ -f "$subject" ] && [ -r "$subject" ]; then
        HEAD=$(tool head)
        if ! "$HEAD" -c 20971521 "$subject" > "$body" 2>/dev/null; then
            rm -f "$body"
        fi
    else
        rm -f "$body"
    fi
    printf '%s\n' "$token" "$kind" "$subject" "$cmd" > "$req" || {
        rm -f "$req" "$ver" "$body"
        return 1
    }
    i=0
    while [ "$i" -lt 180 ]; do
        now=$("$DATE" +%s 2>/dev/null) || {
            rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
            return 1
        }
        beat=$("$CAT" "$BEAT" 2>/dev/null) || beat=0
        case $beat in
            ""|*[!0-9]*)
                rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
                return 1
                ;;
        esac
        if [ "$beat" -lt $((now - 3)) ]; then
            rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
            return 1
        fi
        if [ -r "$ver" ]; then
            line=$("$CAT" "$ver" 2>/dev/null)
            case $line in
                "ALLOW $token")
                    rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
                    return 0
                    ;;
                "DENY $token")
                    rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
                    return 1
                    ;;
            esac
        fi
        "$SLEEP" 1
        i=$((i + 1))
    done
    rm -f "$req" "$ver" "$body" "$GATE/$$.busy"
    return 1
}

review_text() {
    text=$1
    if ! suspicious "$text"; then
        return 0
    fi
    FLAT=$(printf '%s' "$text" | "$(tool tr)" -d "\"'")
    kind=inline
    subject=-
    for word in $FLAT; do
        case $word in
            /data/local/tmp/tgfg-*|/data/local/tmp/tianguafangge/*|/data/adb/tianguafangge/*)
                ;;
            /sdcard/*|/storage/*|/mnt/sdcard/*|/mnt/runtime/*|/data/media/*|/tmp/*|/data/user/*|/data/data/*|*.sh|*.bash)
                kind=file
                subject=$word
                break
                ;;
        esac
    done
    hold "$text" "$kind" "$subject"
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
        -c) prev=-c ;;
    esac
done

if [ -n "$cmd" ]; then
    review_text "$cmd" || exit 126
    exec "$REAL" "$@"
fi

for arg in "$@"; do
    case $arg in
        /sdcard/*|/storage/*|/mnt/*|/data/media/*|/data/user/*|/data/data/*|/tmp/*|*.sh|*.bash)
            review_text "$arg" || exit 126
            exec "$REAL" "$@"
            ;;
    esac
done

if [ -t 0 ]; then
    exec "$REAL" "$@"
fi

mkdir -p "$GATE" 2>/dev/null || exit 126
fifo=$GATE/$$.fifo
rm -f "$fifo"
MKFIFO=$(tool mkfifo)
"$MKFIFO" "$fifo" 2>/dev/null || exit 126
"$REAL" "$@" < "$fifo" &
kid=$!
exec 3>"$fifo" || {
    kill -KILL "$kid" 2>/dev/null
    rm -f "$fifo"
    exit 126
}
while IFS= read -r line || [ -n "$line" ]; do
    case $line in
        *'rm -rf /'*|*'rm -fr /'*|*'rm -r /'*|*'dd if='*|*'dd of=/dev/'*|*'blkdiscard '*|*'mkfs'*|*'chmod 777 /system'*|*'chmod 777 /data'*|*'setprop ro.secure'*|*'reboot'*)
            review_text "$line" || {
                kill -KILL "$kid" 2>/dev/null
                exec 3>&-
                rm -f "$fifo"
                exit 126
            }
            ;;
    esac
    printf '%s\n' "$line" >&3
done
exec 3>&-
rm -f "$fifo"
wait "$kid"

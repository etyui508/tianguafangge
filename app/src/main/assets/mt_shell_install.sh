#!/system/bin/sh
# Install the su gate into the init mount namespace.
# Traditional Magisk keeps su at /sbin/su. Newer Magisk uses magisk --path.
# This script is started by `su -mm`, so a plain mount lands in the global
# namespace. It never bind-mounts /system/bin/sh.
BASE=/data/adb/tianguafangge
SRC=$BASE/su.gate.src
IPC=/data/local/tmp/tianguafangge
MARK=$IPC/su.path

mkdir -p "$BASE" "$IPC/gate" || exit 1
chmod 0711 "$BASE" 2>/dev/null
chmod 1777 "$IPC" "$IPC/gate" 2>/dev/null
chcon u:object_r:shell_data_file:s0 "$IPC" "$IPC/gate" 2>/dev/null

is_elf() {
    magic=$(od -An -tx1 -N4 "$1" 2>/dev/null)
    case $magic in
        *7f*45*4c*46*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_gate() {
    [ -f "$1" ] || return 1
    exec 3< "$1" || return 1
    read -r _ <&3
    read -r line <&3
    exec 3<&-
    case $line in
        *tianguafangge-su-gate*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

MP=""
if command -v magisk >/dev/null 2>&1; then
    MP=$(magisk --path 2>/dev/null)
fi
if [ -z "$MP" ] && [ -x /sbin/magisk ]; then
    MP=$(/sbin/magisk --path 2>/dev/null)
fi
if [ -z "$MP" ] && [ -x /debug_ramdisk/magisk ]; then
    MP=$(/debug_ramdisk/magisk --path 2>/dev/null)
fi

SU_PATH=""
if [ -n "$MP" ] && [ -e "$MP/su" ]; then
    SU_PATH=$MP/su
fi
if [ -z "$SU_PATH" ]; then
    for p in /sbin/su /debug_ramdisk/su /system/bin/su /system/xbin/su; do
        if [ -e "$p" ]; then
            SU_PATH=$p
            break
        fi
    done
fi
if [ -z "$SU_PATH" ]; then
    echo "FAIL no-su"
    exit 1
fi

# /sbin/su is usually a symlink to the magisk binary. mount follows that
# link and would replace /sbin/magisk itself. Never mount a path named magisk.
case ${SU_PATH##*/} in
    magisk)
        echo "FAIL magisk-binary"
        exit 1
        ;;
esac

file_ctx() {
    ls -Zd "$1" 2>/dev/null | awk '{print $1}'
}

REALDIR=""
for dir in ${MP:+$MP/tianguafangge} /sbin/tianguafangge /debug_ramdisk/tianguafangge; do
    mkdir -p "$dir" 2>/dev/null || continue
    chmod 755 "$dir" 2>/dev/null || continue
    REALDIR=$dir
    break
done
if [ -z "$REALDIR" ]; then
    echo "FAIL no-real-dir"
    exit 1
fi
REAL=$REALDIR/su

LINK_TEXT=""
REAL_BIN=""
if [ -L "$SU_PATH" ]; then
    LINK_TEXT=$(readlink "$SU_PATH" 2>/dev/null)
    REAL_BIN=$(readlink -f "$SU_PATH" 2>/dev/null)
else
    parent=${SU_PATH%/*}
    if [ -n "$parent" ] && [ -e "$parent/magisk" ] && [ "$parent/magisk" -ef "$SU_PATH" ]; then
        REAL_BIN=$parent/magisk
    else
        REAL_BIN=$SU_PATH
    fi
fi
if [ -z "$REAL_BIN" ] || [ "$REAL_BIN" = "$SU_PATH" -a -L "$SU_PATH" ]; then
    echo "FAIL no-elf"
    exit 1
fi

# Keep a private handle on the real shell, then publish the mtio launcher.
# real/sh is a bind of the original inode. Nothing here mounts over
# /system/bin/sh in the global namespace.
setup_mtio_shell() {
    mkdir -p "$BASE/real" || return 1
    if ! is_elf /system/bin/sh; then
        echo "FAIL no-system-sh"
        return 1
    fi
    if [ ! -e "$BASE/real/sh" ]; then
        : > "$BASE/real/sh" || return 1
    fi
    if ! is_elf "$BASE/real/sh"; then
        mount --bind /system/bin/sh "$BASE/real/sh" || return 1
    fi
    if ! is_elf "$BASE/real/sh"; then
        echo "FAIL no-real-sh"
        return 1
    fi
    if [ -s "$BASE/sh.gate.src" ]; then
        if [ ! -f "$BASE/sh.gate" ] || ! grep -q 'gate-sh-1' "$BASE/sh.gate" 2>/dev/null; then
            tmp=$BASE/sh.gate.new
            if sed "s#__REAL_SH__#$BASE/real/sh#g" "$BASE/sh.gate.src" > "$tmp"; then
                cat "$tmp" > "$BASE/sh.gate"
                chmod 755 "$BASE/sh.gate" 2>/dev/null
                chcon u:object_r:shell_exec:s0 "$BASE/sh.gate" 2>/dev/null
            fi
            rm -f "$tmp"
        fi
    fi
    if [ -s "$BASE/mtio.launch.src" ]; then
        cp "$BASE/mtio.launch.src" "$BASE/mtio.launch" || return 1
        chmod 755 "$BASE/mtio.launch" 2>/dev/null
    fi
    return 0
}

# An mtio daemon started before the private shell gate does not check scripts.
retire_plain_mtio() {
    for dir in /proc/[0-9]*; do
        pid=${dir##*/}
        case $pid in
            *[!0-9]*) continue ;;
        esac
        cmd=$(tr '\0' ' ' < "$dir/cmdline" 2>/dev/null) || continue
        case $cmd in
            *mtio\ daemon*)
                if ! grep -q 'sh.gate' "$dir/mountinfo" 2>/dev/null; then
                    kill -KILL "$pid" 2>/dev/null
                fi
                ;;
        esac
    done
}

setup_mtio_shell || true

# Already wrapped, and the magisk binary is still the original ELF.
# Refresh the wrapper text once, into the mounted inode, when the running
# copy does not yet know how to stash the script body.
if is_gate "$SU_PATH" && is_elf "$REAL_BIN"; then
    GATE=$REALDIR/gate
    if [ -s "$SRC" ] && [ -f "$GATE" ] && ! grep -q 'gate-mtio-1' "$GATE" 2>/dev/null; then
        tmp=$GATE.refresh
        if sed "s#__REAL_SU__#$REAL#g" "$SRC" > "$tmp"; then
            cat "$tmp" > "$GATE"
            chmod 755 "$GATE" 2>/dev/null
            chcon u:object_r:shell_exec:s0 "$GATE" 2>/dev/null
        fi
        rm -f "$tmp"
    fi
    retire_plain_mtio
    echo "MOUNTED $SU_PATH"
    echo "OK"
    exit 0
fi
if ! is_elf "$REAL_BIN"; then
    echo "FAIL no-elf"
    exit 1
fi
ctx=$(file_ctx "$REAL_BIN")
case $ctx in
    *:rootfs:*|"")
        echo "FAIL rootfs"
        exit 1
        ;;
esac

# Exec a path whose basename is su. The inode stays the original magisk
# binary, so it keeps magisk_exec and shell is allowed to execute it.
rm -f "$REALDIR/su" "$REALDIR/su.bin"
if [ "$REAL_BIN" = "$SU_PATH" ]; then
    cp "$REAL_BIN" "$REALDIR/su.bin" || exit 1
    chmod 755 "$REALDIR/su.bin" || exit 1
    chcon "$ctx" "$REALDIR/su.bin" 2>/dev/null
    got=$(file_ctx "$REALDIR/su.bin")
    case $got in
        *:rootfs:*|"")
            rm -f "$REALDIR/su.bin"
            echo "FAIL rootfs"
            exit 1
            ;;
    esac
    if ! is_elf "$REALDIR/su.bin"; then
        echo "FAIL no-elf"
        exit 1
    fi
    ln -s su.bin "$REAL" || exit 1
    REAL_BIN=$REALDIR/su.bin
else
    ln -s "$REAL_BIN" "$REAL" || exit 1
fi
chmod 755 "$REALDIR" 2>/dev/null

if [ ! -s "$SRC" ]; then
    echo "FAIL no-wrapper"
    exit 1
fi
GATE=$REALDIR/gate
sed "s#__REAL_SU__#$REAL#g" "$SRC" > "$GATE" || exit 1
chmod 755 "$GATE" || exit 1
chcon u:object_r:shell_exec:s0 "$GATE" 2>/dev/null

printf '%s\n' "$SU_PATH" "$LINK_TEXT" > "$MARK"
chmod 644 "$MARK" 2>/dev/null

BB=""
for p in ${MP:+$MP/.magisk/busybox} /sbin/.magisk/busybox /debug_ramdisk/.magisk/busybox /data/adb/magisk/busybox; do
    if [ -x "$p" ]; then
        BB=$p
        break
    fi
done
if [ -z "$BB" ]; then
    for p in /data/app/*/lib/*/libbusybox.so /data/app/*/*/lib/*/libbusybox.so; do
        if [ -x "$p" ]; then
            BB=$p
            break
        fi
    done
fi

# Replace a symlink with a regular file before the bind, in the init
# namespace. Otherwise the mount lands on /sbin/magisk.
cat > "$BASE/bindsu.sh" << EOF
#!/system/bin/sh
SU_PATH='$SU_PATH'
GATE='$GATE'
LINK='$LINK_TEXT'
REAL_BIN='$REAL_BIN'
if [ -L "\$SU_PATH" ]; then
    rm -f "\$SU_PATH" || exit 1
    : > "\$SU_PATH" || exit 1
    chmod 755 "\$SU_PATH" 2>/dev/null
fi
if ! mount --bind "\$GATE" "\$SU_PATH"; then
    if [ -n "\$LINK" ]; then
        rm -f "\$SU_PATH"
        ln -s "\$LINK" "\$SU_PATH"
    fi
    exit 1
fi
magic=\$(od -An -tx1 -N4 "\$REAL_BIN" 2>/dev/null)
case \$magic in
    *7f*45*4c*46*)
        ;;
    *)
        umount "\$SU_PATH" 2>/dev/null
        if [ -n "\$LINK" ]; then
            rm -f "\$SU_PATH"
            ln -s "\$LINK" "\$SU_PATH"
        fi
        exit 1
        ;;
esac
exit 0
EOF
chmod 755 "$BASE/bindsu.sh" || exit 1

my_ns=$(readlink /proc/self/ns/mnt 2>/dev/null)
init_ns=$(readlink /proc/1/ns/mnt 2>/dev/null)
mounted=0
if [ -n "$my_ns" ] && [ "$my_ns" = "$init_ns" ]; then
    if sh "$BASE/bindsu.sh"; then
        mounted=1
    elif [ -n "$BB" ] && "$BB" sh "$BASE/bindsu.sh"; then
        mounted=1
    fi
elif [ -n "$BB" ]; then
    if "$BB" nsenter -t 1 -m -- /system/bin/sh "$BASE/bindsu.sh"; then
        mounted=1
    fi
fi

if [ "$mounted" -eq 1 ] && is_gate "$SU_PATH" && is_elf "$REAL_BIN"; then
    retire_plain_mtio
    echo "MOUNTED $SU_PATH"
    echo "OK"
    exit 0
fi
if [ -n "$BB" ]; then
    "$BB" nsenter -t 1 -m -- "$BB" umount "$SU_PATH" 2>/dev/null
fi
umount "$SU_PATH" 2>/dev/null
if [ -n "$LINK_TEXT" ] && [ ! -L "$SU_PATH" ]; then
    rm -f "$SU_PATH"
    ln -s "$LINK_TEXT" "$SU_PATH"
fi
echo "FAIL mount"
exit 1

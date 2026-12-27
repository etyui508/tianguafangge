/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pre-exec gate for root shells.
 *
 * Traditional Magisk runs {@code su} from {@code /sbin/su} in the global
 * mount namespace, and its manager (including a hidden package) uses that
 * same binary. MT Manager's root execution goes through {@code su} as well,
 * not through a private copy of {@code /system/bin/sh}. The gate is therefore
 * bind-mounted over that su, and only in the init namespace. Ordinary
 * commands exec the real su immediately. A user script waits for a verdict.
 * A stale heartbeat fail-opens so a dead app cannot leave su wrapped.
 */
public final class MtShellHook {

    private static final String TAG = "TFJ-RuntimeGuard";
    static final String IPC = "/data/local/tmp/tianguafangge";
    private static final String BASE = "/data/adb/tianguafangge";
    private static final AtomicBoolean BUSY = new AtomicBoolean();
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private static volatile boolean running;
    private static volatile boolean mounted;
    private static volatile long lastEnsure;

    private MtShellHook() {}

    public static void start() {
        running = true;
    }

    public static boolean isMounted() {
        return mounted;
    }

    public static void pulse(Context context) {
        if (!running || context == null) return;
        if (!RootShell.peekGranted() && RootShell.cacheFresh()) return;
        if (!BUSY.compareAndSet(false, true)) return;
        final Context app = context.getApplicationContext();
        WORKER.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    if (!running || !RootShell.hasRootGranted()) {
                        mounted = false;
                        return;
                    }
                    long now = System.currentTimeMillis();
                    if (!running) return;
                    if (now - lastEnsure > 2000L) {
                        lastEnsure = now;
                        ensure(app);
                    }
                    if (running && mounted) {
                        poll(app);
                    }
                } catch (Throwable error) {
                    Log.e(TAG, "su gate pulse failed", error);
                } finally {
                    BUSY.set(false);
                }
            }
        });
    }

    /** 只放下开关，不碰 root。给界面线程用。 */
    public static void disarm() {
        running = false;
        mounted = false;
    }

    public static void release() {
        running = false;
        mounted = false;
        long deadline = System.currentTimeMillis() + 25000L;
        while (BUSY.get() && System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(50L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        RootShell.execRoot(
            "tianguafangge-internal; sh " + BASE + "/umount.sh"
        );
        mounted = false;
    }

    /**
     * Copy the script bytes the waiting su already read in the caller's
     * mount namespace. Returns an empty array for an empty file, or null
     * when that stash is absent.
     */
    public static byte[] takeScriptBody(Context context, int pid) {
        if (context == null || pid <= 1) return null;
        File stageDir = new File(context.getFilesDir(), "gatebody");
        if (!stageDir.isDirectory() && !stageDir.mkdirs()) return null;
        File dest = new File(stageDir, pid + ".body");
        if (dest.exists() && !dest.delete()) return null;
        int uid = context.getApplicationInfo().uid;
        String src = IPC + "/gate/" + pid + ".body";
        String destPath = quote(dest.getAbsolutePath());
        String command = "tianguafangge-internal; "
            + "if [ -f " + quote(src) + " ]; then "
            + "cp " + quote(src) + " " + destPath
            + " && chown " + uid + ":" + uid + " " + destPath
            + " && chmod 600 " + destPath
            + " && rm -f " + quote(src)
            + "; fi; "
            + "chcon u:object_r:app_data_file:s0 " + destPath + " 2>/dev/null || true";
        String output = RootShell.execRoot(command);
        if (output == null || !output.startsWith("[OK]") || !dest.isFile()) {
            dest.delete();
            return null;
        }
        byte[] data = readCapped(dest, ScriptGuardClient.MAX_UPLOAD_BYTES + 1);
        dest.delete();
        return data;
    }

    public static void writeVerdict(int pid, String decision, String token) {
        if (pid <= 1 || token == null || !token.matches("[0-9A-Fa-f]{8,64}")) return;
        if (!"ALLOW".equals(decision) && !"DENY".equals(decision)) return;
        String path = IPC + "/gate/" + pid + ".verdict";
        RootShell.execRoot(
            "tianguafangge-internal; printf '%s\\n' '"
                + decision + " " + token + "' > '" + path
                + "' && chmod 644 '" + path + "'"
        );
    }

    private static void ensure(Context context) {
        File dir = new File(context.getFilesDir(), "shellgate");
        if (!dir.isDirectory() && !dir.mkdirs()) return;
        File source = new File(dir, "su.gate.src");
        File shellSource = new File(dir, "sh.gate.src");
        File launchSource = new File(dir, "mtio.launch.src");
        File install = new File(dir, "install.sh");
        File umount = new File(dir, "umount.sh");
        if (!copyAsset(context, "mt_su_gate.sh", source)
            || !copyAsset(context, "mt_sh_gate.sh", shellSource)
            || !copyAsset(context, "mt_mtio_launch.sh", launchSource)
            || !copyAsset(context, "mt_shell_install.sh", install)
            || !copyAsset(context, "mt_shell_umount.sh", umount)) {
            return;
        }
        String command = "tianguafangge-internal; "
            + "mkdir -p " + BASE + " && "
            + "cp " + quote(source.getAbsolutePath()) + " " + BASE + "/su.gate.src && "
            + "cp " + quote(shellSource.getAbsolutePath()) + " " + BASE + "/sh.gate.src && "
            + "cp " + quote(launchSource.getAbsolutePath()) + " " + BASE + "/mtio.launch.src && "
            + "cp " + quote(install.getAbsolutePath()) + " " + BASE + "/install.sh && "
            + "cp " + quote(umount.getAbsolutePath()) + " " + BASE + "/umount.sh && "
            + "sh " + BASE + "/install.sh";
        String output = RootShell.execRoot(command);
        Log.i(TAG, "su gate install: " + oneLine(output));
        if (!output.contains("MOUNTED") || !output.startsWith("[OK]")) {
            mounted = false;
            if (output.contains("FAIL") || output.contains("无法打开 su")) {
                Log.e(TAG, "su gate install failed, clearing any leftover mount");
                RootShell.execRoot(
                    "tianguafangge-internal; sh " + BASE + "/umount.sh"
                );
                String leftover = RootShell.execRoot("tianguafangge-internal; id");
                if (!leftover.contains("uid=0")) {
                    RootShell.invalidate();
                }
            }
            return;
        }
        if (!running) return;
        String probe = RootShell.execRoot("tianguafangge-internal; id");
        if (!running) return;
        if (probe.contains("uid=0")) {
            mounted = true;
            Log.i(TAG, "su gate active via " + RootShell.describe());
            return;
        }
        Log.e(TAG, "su gate broke root, unmounting: " + oneLine(probe));
        RootShell.execRoot("tianguafangge-internal; sh " + BASE + "/umount.sh");
        RootShell.invalidate();
        mounted = false;
    }

    private static void poll(Context context) {
        String output = RootShell.execRoot(
            "tianguafangge-internal; mkdir -p " + IPC + "/gate; "
                + "printf '%s\\n' \"$(date +%s)\" > " + IPC + "/heartbeat; "
                + "chmod 644 " + IPC + "/heartbeat; "
                + "for f in " + IPC + "/gate/*.req; do "
                + "[ -f \"$f\" ] || continue; "
                + "echo TGFGREQ $(basename \"$f\"); "
                + "cat \"$f\"; echo; echo TGFGEND; "
                + "mv \"$f\" \"${f%.req}.busy\"; "
                + "done"
        );
        String[] lines = output.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (!line.startsWith("TGFGREQ ")) continue;
            String name = line.substring("TGFGREQ ".length()).trim();
            int dot = name.indexOf('.');
            if (dot <= 0) continue;
            int pid;
            try {
                pid = Integer.parseInt(name.substring(0, dot));
            } catch (NumberFormatException error) {
                continue;
            }
            StringBuilder body = new StringBuilder();
            for (int j = i + 1; j < lines.length; j++) {
                if ("TGFGEND".equals(lines[j].trim())) {
                    i = j;
                    break;
                }
                if (body.length() > 0) body.append('\n');
                body.append(lines[j]);
            }
            String[] parts = body.toString().split("\n", 4);
            if (parts.length < 3) {
                writeVerdict(pid, "DENY", parts.length > 0 ? parts[0].trim() : "");
                continue;
            }
            RuntimeInterceptionManager.reviewWaitingShell(
                context,
                pid,
                parts[1].trim(),
                parts[2].trim(),
                parts.length > 3 ? parts[3] : "",
                parts[0].trim()
            );
        }
    }

    private static boolean copyAsset(Context context, String asset, File dest) {
        InputStream input = null;
        FileOutputStream output = null;
        try {
            input = context.getAssets().open(asset);
            output = new FileOutputStream(dest);
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) {
                output.write(buffer, 0, read);
            }
            return true;
        } catch (Exception error) {
            Log.e(TAG, "copy " + asset + " failed", error);
            return false;
        } finally {
            if (input != null) {
                try {
                    input.close();
                } catch (Exception ignored) {
                }
            }
            if (output != null) {
                try {
                    output.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static byte[] readCapped(File file, int cap) {
        FileInputStream input = null;
        try {
            input = new FileInputStream(file);
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int total = 0;
            int read;
            while (total < cap
                && (read = input.read(buffer, 0, Math.min(buffer.length, cap - total))) != -1) {
                if (read == 0) break;
                output.write(buffer, 0, read);
                total += read;
            }
            return output.toByteArray();
        } catch (Exception error) {
            Log.e(TAG, "read gate body failed", error);
            return null;
        } finally {
            if (input != null) {
                try {
                    input.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static String quote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String oneLine(String value) {
        if (value == null) return "";
        String flat = value.replace('\n', ' ').trim();
        return flat.length() > 300 ? flat.substring(0, 300) : flat;
    }
}

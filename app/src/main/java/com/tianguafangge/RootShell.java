/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;

/**
 * 提权工具（临时 root 会话）。
 *
 * 重要说明：本工具不能凭空给设备获取 root，也不包含任何提权漏洞利用。
 * 它只在设备本身已经 root（如已刷 Magisk）、用户在超级管理弹窗里点允许后，
 * 打开一次性的 su 会话执行命令；命令执行完进程立即结束，不保留常驻提权。
 * 未授权 / 未 root 时所有提权调用都会失败并返回提示。
 */
public final class RootShell {

    private RootShell() {}

    /**
     * Traditional Magisk exposes su at /sbin/su and expects {@code -mm}
     * (global mount namespace). Newer Magisk uses /debug_ramdisk/su.
     * PATH lookup alone misses both, and a plain {@code su -c} stays in the
     * app namespace so the manager's global modules are invisible.
     */
    private static final String[] SU_BINS = {
        "/sbin/su",
        "/debug_ramdisk/su",
        "su",
        "/system/bin/su",
        "/system/xbin/su",
        "/system/sbin/su",
        "/su/bin/su",
        "/magisk/.core/bin/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su"
    };
    private static final int NOT_FOUND = -1;
    private static final int GRANTED = 0;
    private static final int DENIED = 1;
    private static final int BAD_FLAG = 3;
    private static final int TIMEOUT = 4;
    private static final Object LOCK = new Object();
    private static String[] cachedPrefix;
    private static long cachedUntil;
    private static boolean cachedOk;
    private static boolean binarySeen;
    private static int probeMiss = 3;
    private static String cachedLabel = "不可用";

    /** 检测设备上是否存在 su 二进制（不等于已授权，仅表示可能已 root）。 */
    public static boolean suBinaryExists() {
        if (cachedOk || binarySeen) return true;
        for (String path : SU_BINS) {
            if ("su".equals(path)) continue;
            if (new File(path).exists()) return true;
        }
        String out = execShell(new String[]{"which", "su"});
        return out != null && out.trim().length() > 0;
    }

    /**
     * 测试 su 是否已被授予授权。
     * 先试传统面具的全局命名空间，再退回普通 su -c。
     */
    public static boolean hasRootGranted() {
        return resolve() != null;
    }

    /** 当前认到的 root 实现，例如「传统面具，全局命名空间」。 */
    public static String describe() {
        synchronized (LOCK) {
            return cachedOk ? cachedLabel : "不可用";
        }
    }

    /** 最近一次探测还在有效期内，界面可以用缓存，不必再弹管理器。 */
    public static boolean cacheFresh() {
        synchronized (LOCK) {
            return System.currentTimeMillis() < cachedUntil;
        }
    }

    /** 只读缓存。不会执行 su，也不会让管理器再弹一次授权。 */
    public static boolean peekGranted() {
        synchronized (LOCK) {
            return cachedOk && System.currentTimeMillis() < cachedUntil;
        }
    }

    /** 界面上的一行状态。不主动探测。 */
    public static String statusLine() {
        synchronized (LOCK) {
            if (cachedOk && System.currentTimeMillis() < cachedUntil) {
                return "已授权（" + cachedLabel + "）";
            }
            if (System.currentTimeMillis() < cachedUntil
                && cachedLabel != null
                && !"不可用".equals(cachedLabel)) {
                return cachedLabel;
            }
            if (binarySeen) return "发现 su，尚未授权";
            return "不可用";
        }
    }

    public static void invalidate() {
        synchronized (LOCK) {
            cachedUntil = 0L;
            cachedOk = false;
            cachedPrefix = null;
        }
    }

    private static String[] resolve() {
        synchronized (LOCK) {
            long now = System.currentTimeMillis();
            if (now < cachedUntil) {
                return cachedOk ? copyOf(cachedPrefix) : null;
            }
            String[] found = probeAll();
            cachedPrefix = found;
            cachedOk = found != null;
            long hold = 60000L;
            if (found == null) {
                if (probeMiss == TIMEOUT) hold = 20000L;
                else if (probeMiss == DENIED) hold = 60000L;
                else hold = 3000L;
                if (probeMiss != DENIED && probeMiss != TIMEOUT) {
                    cachedLabel = "不可用";
                }
            }
            cachedUntil = now + hold;
            return found == null ? null : copyOf(found);
        }
    }

    private static String[] probeAll() {
        probeMiss = 3;
        for (String bin : SU_BINS) {
            boolean magiskLike = bin.contains("/sbin/")
                || bin.contains("debug_ramdisk")
                || "su".equals(bin);
            if (magiskLike) {
                int master = runId(new String[]{bin, "-mm", "-c"});
                if (master == NOT_FOUND) continue;
                binarySeen = true;
                if (master == GRANTED) {
                    cachedLabel = labelFor(bin, true);
                    return new String[]{bin, "-mm", "-c"};
                }
                if (master == BAD_FLAG) {
                    String[] plain = acceptPlain(bin);
                    if (plain != null) return plain;
                    if (probeMiss == DENIED || probeMiss == TIMEOUT) return null;
                    continue;
                }
                if (master == DENIED || master == TIMEOUT) {
                    markStopped(master);
                    return null;
                }
                String[] plain = acceptPlain(bin);
                if (plain != null) return plain;
                if (probeMiss == DENIED || probeMiss == TIMEOUT) return null;
                continue;
            }
            String[] plain = acceptPlain(bin);
            if (plain != null) return plain;
            if (probeMiss == DENIED || probeMiss == TIMEOUT) return null;
        }
        cachedLabel = "不可用";
        probeMiss = 3;
        return null;
    }

    /**
     * One plain {@code su -c id}. A denial or a hung manager dialog stops the
     * search so the user is not prompted once per path.
     */
    private static String[] acceptPlain(String bin) {
        int plain = runId(new String[]{bin, "-c"});
        if (plain == NOT_FOUND) return null;
        binarySeen = true;
        if (plain == GRANTED) {
            cachedLabel = labelFor(bin, false);
            return new String[]{bin, "-c"};
        }
        if (plain == BAD_FLAG) {
            int legacy = runId(new String[]{bin, "0"});
            if (legacy == GRANTED) {
                cachedLabel = labelFor(bin, false);
                return new String[]{bin, "0"};
            }
            if (legacy == DENIED || legacy == TIMEOUT) markStopped(legacy);
            return null;
        }
        if (plain == DENIED || plain == TIMEOUT) markStopped(plain);
        return null;
    }

    private static void markStopped(int code) {
        probeMiss = code == TIMEOUT ? TIMEOUT : DENIED;
        cachedLabel = code == TIMEOUT ? "等待管理器授权" : "管理器已拒绝";
    }

    private static int runId(String[] prefix) {
        String[] argv = argv(prefix, "id");
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(argv);
            boolean finished = process.waitFor(15L, java.util.concurrent.TimeUnit.SECONDS);
            if (!finished) {
                process.destroy();
                return TIMEOUT;
            }
            int code = process.exitValue();
            String out = readAll(process.getInputStream());
            String err = readAll(process.getErrorStream());
            if (code == 0 && out != null && out.contains("uid=0")) return GRANTED;
            String combined = (out == null ? "" : out) + (err == null ? "" : err);
            String lower = combined.toLowerCase(java.util.Locale.US);
            if (lower.contains("invalid")
                || lower.contains("unrecognized")
                || lower.contains("unknown option")
                || lower.contains("usage")) {
                return BAD_FLAG;
            }
            if (out != null && out.contains("uid=")) return DENIED;
            if (code == 1) return DENIED;
            return code == 0 ? DENIED : code;
        } catch (Exception e) {
            if (process != null) process.destroy();
            return NOT_FOUND;
        }
    }

    private static String labelFor(String bin, boolean mountMaster) {
        String ns = mountMaster ? "，全局命名空间" : "";
        if (bin.contains("/ksu/")) return "KernelSU" + ns;
        if (bin.contains("/ap/")) return "APatch" + ns;
        if (bin.contains("/sbin/")) return "传统面具" + ns;
        if (bin.contains("debug_ramdisk")) return "面具" + ns;
        if (mountMaster) return "面具" + ns;
        return "su";
    }

    private static String[] argv(String[] prefix, String command) {
        String[] argv = new String[prefix.length + 1];
        System.arraycopy(prefix, 0, argv, 0, prefix.length);
        argv[prefix.length] = command;
        return argv;
    }

    private static String[] copyOf(String[] value) {
        String[] copy = new String[value.length];
        System.arraycopy(value, 0, copy, 0, value.length);
        return copy;
    }

    /**
     * 一次性 root 执行命令（临时会话，用完即销毁）。
     * @return 执行结果；第一行是状态：[OK]/[DENIED]/[ERROR]，后面是标准输出。
     */
    public static String execRoot(String command) {
        return execRoot(command, 20000L);
    }

    public static String execRoot(String command, long timeoutMs) {
        String[] prefix = resolve();
        if (prefix == null) {
            return "[DENIED] 没有可用的 root。传统面具请在管理器里允许本应用；"
                + "su 通常在 /sbin/su，新版面具在 /debug_ramdisk/su。";
        }
        long waitMs = timeoutMs < 1000L ? 20000L : timeoutMs;
        String result = execRootOnce(argv(prefix, command), waitMs);
        if (result.startsWith("[ERROR] 无法打开 su")) {
            invalidate();
            prefix = resolve();
            if (prefix == null) return result;
            result = execRootOnce(argv(prefix, command), waitMs);
        }
        return result;
    }

    public static String execRootWithStdin(String command, File input) {
        if (input == null || !input.isFile()) return "[ERROR] 缺少要传入的文件";
        String[] prefix = resolve();
        if (prefix == null) {
            return "[DENIED] 没有可用的 root。传统面具请在管理器里允许本应用。";
        }
        return execRootOnceWithStdin(argv(prefix, command), input);
    }

    private static String execRootOnce(String[] command, long timeoutMs) {
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(command);
            final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outReader = streamReader(p.getInputStream(), stdout);
            Thread errReader = streamReader(p.getErrorStream(), stderr);
            outReader.start();
            errReader.start();
            boolean finished = p.waitFor(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
            if (!finished) {
                p.destroy();
                outReader.join(500L);
                errReader.join(500L);
                return "[ERROR] 提权命令超时";
            }
            outReader.join(2000L);
            errReader.join(800L);
            int code = p.exitValue();
            StringBuilder sb = new StringBuilder();
            if (code == 0) {
                sb.append("[OK] 提权命令执行完成 (exit=0)\n");
            } else if (code == 1) {
                sb.append("[DENIED] 提权被拒绝或未授权 (exit=").append(code).append(")\n");
            } else {
                sb.append("[ERROR] 命令异常退出 (exit=").append(code).append(")\n");
            }
            sb.append(stdout.toString("UTF-8"));
            String err = stderr.toString("UTF-8");
            if (err.trim().length() > 0) sb.append(err);
            return sb.toString();
        } catch (Exception e) {
            if (p != null) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
            return "[ERROR] 无法打开 su 会话：" + e.getMessage();
        }
    }

    private static String execRootOnceWithStdin(String[] command, File input) {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(command);
            final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outReader = streamReader(process.getInputStream(), stdout);
            Thread errReader = streamReader(process.getErrorStream(), stderr);
            outReader.start();
            errReader.start();
            if (!writeStdin(process, input)) {
                process.destroy();
                return "[ERROR] root 无法写入命令输入";
            }
            outReader.join(120000L);
            int code;
            if (outReader.isAlive()) {
                process.destroy();
                code = 124;
            } else {
                errReader.join(800L);
                code = process.waitFor();
            }
            StringBuilder sb = new StringBuilder();
            if (code == 0) {
                sb.append("[OK] 提权命令执行完成 (exit=0)\n");
            } else if (code == 124) {
                sb.append("[ERROR] 提权命令超时\n");
            } else if (code == 1) {
                sb.append("[DENIED] 提权被拒绝或未授权 (exit=").append(code).append(")\n");
            } else {
                sb.append("[ERROR] 命令异常退出 (exit=").append(code).append(")\n");
            }
            sb.append(stdout.toString("UTF-8"));
            sb.append(stderr.toString("UTF-8"));
            return sb.toString();
        } catch (Exception e) {
            if (process != null) {
                try {
                    process.destroy();
                } catch (Throwable ignored) {
                }
            }
            return "[ERROR] 无法打开 su 会话：" + e.getMessage();
        }
    }

    private static boolean writeStdin(Process process, File input) {
        OutputStream stdin = null;
        FileInputStream source = null;
        try {
            stdin = process.getOutputStream();
            source = new FileInputStream(input);
            byte[] buffer = new byte[65536];
            int read;
            while ((read = source.read(buffer)) != -1) {
                stdin.write(buffer, 0, read);
            }
            stdin.flush();
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (source != null) {
                try {
                    source.close();
                } catch (Throwable ignored) {
                }
            }
            if (stdin != null) {
                try {
                    stdin.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static Thread streamReader(final InputStream input, final ByteArrayOutputStream output) {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    byte[] buffer = new byte[8192];
                    int read;
                    while ((read = input.read(buffer)) != -1) {
                        output.write(buffer, 0, read);
                    }
                } catch (Throwable ignored) {
                } finally {
                    try {
                        input.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "tfj-root-stream");
        thread.setDaemon(true);
        return thread;
    }

    /** 普通 shell（非 root）执行命令。 */
    public static String execShell(String[] cmd) {
        StringBuilder sb = new StringBuilder();
        try {
            Process p = Runtime.getRuntime().exec(cmd);
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append("\n");
            }
            br.close();
            p.waitFor();
        } catch (Exception e) {
            sb.append("").append(e.getMessage());
        }
        return sb.toString();
    }

    private static String readAll(java.io.InputStream in) {
        if (in == null) return "";
        StringBuilder sb = new StringBuilder();
        try {
            BufferedReader br = new BufferedReader(new InputStreamReader(in));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append("\n");
            }
            br.close();
        } catch (Exception ignored) {
        }
        return sb.toString();
    }
}

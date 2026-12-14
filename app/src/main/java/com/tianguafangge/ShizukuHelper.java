/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.pm.PackageManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;

import rikka.shizuku.Shizuku;

/**
 * Shizuku 特权通道封装。
 *
 * Shizuku 是「免 root 提权」方案：用户先在设备上启动 Shizuku 服务，
 * 本应用向 Shizuku 申请授权后，就能以 shell(uid 2000) 身份执行 pm/am 等命令，
 * 从而在未 root 的情况下停止、冻结应用。
 *
 * 本类只做三件事：判断可用性、申请授权、执行命令。不做任何越权或提权漏洞利用。
 */
public final class ShizukuHelper {

    /** 授权请求码，必须与 Activity 中的监听保持一致。 */
    public static final int REQUEST_CODE = 3001;

    private ShizukuHelper() {}

    /** Shizuku 服务进程是否在线。 */
    public static boolean isBinderAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * 主动补一次 binder 请求。
     * Shizuku 的 binder 由 ShizukuProvider 在进程启动时向 Shizuku 服务索取；
     * 如果当时 Shizuku 还没启动，之后也不会自动重连，界面就会一直显示「未检测到 Shizuku」。
     * 这里在检测前手动补请求一次，能避免「必须先开 Shizuku 再开本应用」的先后顺序问题。
     */
    public static boolean ensureBinder(android.content.Context ctx) {
        if (isBinderAlive()) return true;
        try {
            rikka.shizuku.ShizukuProvider.requestBinderForNonProviderProcess(ctx);
        } catch (Throwable t) {
            android.util.Log.w("TFJ", "requestBinder failed: " + t);
        }
        return isBinderAlive();
    }

    /** 是否已拿到 Shizuku 授权。 */
    public static boolean hasPermission() {
        try {
            if (Shizuku.isPreV11()) {
                // 旧版 Shizuku 无 checkSelfPermission，退回按可用性判断
                return Shizuku.pingBinder();
            }
            return Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 可用且已授权，才真正能执行命令。 */
    public static boolean isReady() {
        return isBinderAlive() && hasPermission();
    }

    /** 弹出 Shizuku 授权请求。 */
    public static boolean requestPermission() {
        try {
            Shizuku.requestPermission(REQUEST_CODE);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Shizuku 版本号，用于界面展示。 */
    public static int version() {
        try {
            return Shizuku.getVersion();
        } catch (Throwable t) {
            return -1;
        }
    }

    /** 状态描述文本。 */
    public static String statusText() {
        if (!isBinderAlive()) return "未检测到 Shizuku 服务（请先启动 Shizuku）";
        if (!hasPermission()) return "Shizuku 在线，但未授权给本应用";
        return "Shizuku 已授权（v" + version() + "）";
    }

    /**
     * 调起 Shizuku 的远程 shell 进程。
     * Shizuku 13.x 的 API 中 newProcess 不是公开方法，这里通过反射调用
     * （同一个应用内的类，反射访问自己的类不受隐藏 API 限制）。
     */
    private static Process newProcess(String[] cmd) throws Exception {
        java.lang.reflect.Method m = Shizuku.class.getDeclaredMethod(
                "newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        return (Process) m.invoke(null, cmd, null, null);
    }

    /**
     * 以 shell 身份启动一个长驻进程（用于 getevent 监听按键流）。
     * 调用方自己负责读输出和销毁。
     */
    public static Process startShell(String command) throws Exception {
        if (!isReady()) {
            throw new IllegalStateException("Shizuku 未就绪");
        }
        return newProcess(new String[]{"sh", "-c", command});
    }

    /**
     * 以 shell 身份执行命令。
     * @return 输出文本；执行失败时返回以 [ERROR] / [DENIED] 开头的原因。
     */
    public static String exec(String command) {
        return exec(command, 15000L);
    }

    public static String exec(String command, long timeoutMs) {
        return execProcess(command, null, timeoutMs);
    }

    public static String execWithStdin(String command, File input, long timeoutMs) {
        if (input == null || !input.isFile()) return "[ERROR] 缺少要传入的文件";
        return execProcess(command, input, timeoutMs);
    }

    private static String execProcess(String command, File input, long timeoutMs) {
        if (!isBinderAlive()) {
            return "[ERROR] Shizuku 服务未运行";
        }
        if (!hasPermission()) {
            return "[DENIED] 本应用尚未获得 Shizuku 授权";
        }
        try {
            Process p = newProcess(new String[]{"sh", "-c", command});
            final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outReader = streamReader(p.getInputStream(), stdout);
            Thread errReader = streamReader(p.getErrorStream(), stderr);
            outReader.start();
            errReader.start();
            if (input != null && !writeStdin(p, input)) {
                safeDestroy(p);
                return "[ERROR] Shizuku 无法写入命令输入\n"
                    + stdout.toString("UTF-8") + stderr.toString("UTF-8");
            }
            outReader.join(timeoutMs);
            boolean completed = !outReader.isAlive();
            int code;
            if (completed) {
                errReader.join(800L);
                try {
                    code = p.waitFor();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    code = 130;
                }
            } else {
                safeDestroy(p);
                code = 124;
            }
            StringBuilder sb = new StringBuilder();
            if (code == 0) {
                sb.append("[OK] Shizuku 执行完成\n");
            } else if (code == 124) {
                sb.append("[ERROR] Shizuku 命令超时\n");
            } else if (code == 126 || code == 127) {
                sb.append("[DENIED] Shizuku 命令被拒绝或程序不存在\n");
            } else {
                sb.append("[ERROR] Shizuku 返回 ").append(code).append("\n");
            }
            sb.append(stdout.toString("UTF-8"));
            sb.append(stderr.toString("UTF-8"));
            return sb.toString();
        } catch (Throwable t) {
            return "[ERROR] Shizuku 执行异常：" + t.getMessage();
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
        }, "tfj-shizuku-stream");
        thread.setDaemon(true);
        return thread;
    }

    private static void safeDestroy(Process process) {
        try {
            process.destroy();
        } catch (Throwable ignored) {
        }
    }

}

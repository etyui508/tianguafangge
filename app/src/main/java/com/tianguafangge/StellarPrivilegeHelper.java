/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.pm.PackageManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;

import roro.stellar.Stellar;
import roro.stellar.StellarProvider;

/**
 * Native Stellar API client with the Shizuku-compatible API kept as fallback.
 */
public final class StellarPrivilegeHelper {

    public static final int REQUEST_CODE = 3101;
    public static final String PERMISSION = "stellar";

    private StellarPrivilegeHelper() {}

    public static boolean isBinderAlive() {
        try {
            return Stellar.INSTANCE.pingBinder();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean ensureBinder(Context context) {
        if (isBinderAlive()) return true;
        try {
            StellarProvider.Companion.requestBinderForNonProviderProcess(context);
        } catch (Throwable ignored) {
        }
        return isBinderAlive();
    }

    public static boolean hasPermission() {
        try {
            return Stellar.INSTANCE.checkSelfPermission(PERMISSION);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isReady() {
        return isBinderAlive() && hasPermission();
    }

    public static boolean requestPermission() {
        try {
            Stellar.INSTANCE.requestPermission(PERMISSION, REQUEST_CODE);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static int version() {
        try {
            return Stellar.INSTANCE.getVersion();
        } catch (Throwable ignored) {
            return -1;
        }
    }

    public static int uid() {
        try {
            return Stellar.INSTANCE.getUid();
        } catch (Throwable ignored) {
            return -1;
        }
    }

    public static String statusText() {
        if (!isBinderAlive()) return "Stellar 服务未连接";
        if (!hasPermission()) return "Stellar 在线，但未授权";
        return "Stellar 已授权（v" + version() + "，uid=" + uid() + "）";
    }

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
        if (!isBinderAlive()) return "[ERROR] Stellar 服务未连接";
        if (!hasPermission()) return "[DENIED] 本应用尚未获得 Stellar 授权";
        try {
            Process process = Stellar.INSTANCE.newProcess(
                new String[]{"sh", "-c", command},
                null,
                null
            );
            final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outReader = streamReader(process.getInputStream(), stdout);
            Thread errReader = streamReader(process.getErrorStream(), stderr);
            outReader.start();
            errReader.start();
            if (input != null && !writeStdin(process, input)) {
                safeDestroy(process);
                return "[ERROR] Stellar 无法写入命令输入\n"
                    + stdout.toString("UTF-8") + stderr.toString("UTF-8");
            }
            outReader.join(timeoutMs);
            boolean completed = !outReader.isAlive();
            int code;
            if (completed) {
                errReader.join(800L);
                try {
                    code = process.waitFor();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    code = 130;
                }
            } else {
                safeDestroy(process);
                code = 124;
            }
            String status = code == 0
                ? "[OK] Stellar 执行完成\n"
                : code == 124
                    ? "[ERROR] Stellar 命令超时\n"
                    : "[ERROR] Stellar 返回 " + code + "\n";
            return status + stdout.toString("UTF-8") + stderr.toString("UTF-8");
        } catch (Throwable error) {
            return "[ERROR] Stellar 执行异常：" + error.getMessage();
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
        }, "tfj-stellar-stream");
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

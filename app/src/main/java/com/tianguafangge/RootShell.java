/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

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

    private static final String[] SU_CANDIDATES = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/data/local/su",
        "/system/sbin/su"
    };

    /** 检测设备上是否存在 su 二进制（不等于已授权，仅表示可能已 root）。 */
    public static boolean suBinaryExists() {
        for (String path : SU_CANDIDATES) {
            if (new File(path).exists()) return true;
        }
        // which su 作为兜底判断
        String out = execShell(new String[]{"which", "su"});
        return out != null && out.trim().length() > 0;
    }

    /**
     * 测试 su 是否已被授予授权。
     * 执行 `su -c id`，退出码 0 且输出含 uid=0 才算提权成功。
     */
    public static boolean hasRootGranted() {
        if (probeRoot(new String[]{"su", "-c", "id"})) return true;
        return probeRoot(new String[]{"su", "0", "id"});
    }

    private static boolean probeRoot(String[] command) {
        try {
            Process p = Runtime.getRuntime().exec(command);
            int code = p.waitFor();
            String out = readAll(p.getInputStream());
            return code == 0 && out != null && out.contains("uid=0");
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 一次性 root 执行命令（临时会话，用完即销毁）。
     * @return 执行结果；第一行是状态：[OK]/[DENIED]/[ERROR]，后面是标准输出。
     */
    public static String execRoot(String command) {
        if (!suBinaryExists()) {
            return "[ERROR] 设备未发现 su 程序，当前未 root。";
        }
        String first = execRootOnce(new String[]{"su", "-c", command});
        if (first.startsWith("[OK]")) return first;
        String fallback = execRootOnce(new String[]{"su", "0", command});
        return fallback.startsWith("[OK]") ? fallback : first;
    }

    public static String execRootWithStdin(String command, File input) {
        if (input == null || !input.isFile()) return "[ERROR] 缺少要传入的文件";
        if (!suBinaryExists()) {
            return "[ERROR] 设备未发现 su 程序，当前未 root。";
        }
        String first = execRootOnceWithStdin(new String[]{"su", "-c", command}, input);
        if (first.startsWith("[OK]")) return first;
        String fallback = execRootOnceWithStdin(new String[]{"su", "0", command}, input);
        return fallback.startsWith("[OK]") ? fallback : first;
    }

    private static String execRootOnce(String[] command) {
        try {
            Process p = Runtime.getRuntime().exec(command);
            int code = p.waitFor();
            String out = readAll(p.getInputStream());
            String err = readAll(p.getErrorStream());
            StringBuilder sb = new StringBuilder();
            if (code == 0) {
                sb.append("[OK] 提权命令执行完成 (exit=0)\n");
            } else if (code == 1) {
                sb.append("[DENIED] 提权被拒绝或未授权 (exit=").append(code).append(")\n");
            } else {
                sb.append("[ERROR] 命令异常退出 (exit=").append(code).append(")\n");
            }
            if (out != null && out.trim().length() > 0) sb.append(out);
            if (err != null && err.trim().length() > 0) sb.append(err);
            return sb.toString();
        } catch (Exception e) {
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

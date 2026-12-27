/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

/**
 * 统一特权执行器：优先走 Shizuku，没有 Shizuku 再回退 root（su）。
 * 所有需要特权的操作（冻结、停止、清数据、卸载、读系统信息）都从这里走，
 * 这样界面上只需要显示一个「当前通道」，不用每处各写一套判断。
 */
public final class PrivilegedExecutor {

    private PrivilegedExecutor() {}

    public static final String MODE_SHIZUKU = "Shizuku";
    public static final String MODE_STELLAR = "Stellar";
    public static final String MODE_ROOT = "Root";
    public static final String MODE_NONE = "无提权";

    /**
     * 当前可用的提权通道名。
     * root 只看缓存，避免界面每次刷新都向面具管理器再要一次授权。
     */
    public static String currentMode() {
        if (StellarPrivilegeHelper.isReady()) return MODE_STELLAR;
        if (ShizukuHelper.isReady()) return MODE_SHIZUKU;
        if (RootShell.peekGranted()) return MODE_ROOT;
        return MODE_NONE;
    }

    /** 是否具备执行特权命令的能力。root 同样只看缓存。 */
    public static boolean canExecute() {
        if (StellarPrivilegeHelper.isReady()) return true;
        if (ShizukuHelper.isReady()) return true;
        return RootShell.peekGranted();
    }

    /** 执行结果。 */
    public static class Result {
        public final boolean success;
        public final String mode;
        public final String output;

        public Result(boolean success, String mode, String output) {
            this.success = success;
            this.mode = mode;
            this.output = output;
        }
    }

    /**
     * 执行特权命令。
     * 未获得任何提权时直接返回失败，不会静默失败。
     */
    public static Result run(String command) {
        return run(command, 15000L);
    }

    public static Result run(String command, long timeoutMs) {
        if (StellarPrivilegeHelper.isReady()) {
            String out = StellarPrivilegeHelper.exec(command, timeoutMs);
            return new Result(out.startsWith("[OK]"), MODE_STELLAR, out);
        }
        if (ShizukuHelper.isReady()) {
            String out = ShizukuHelper.exec(command, timeoutMs);
            boolean ok = out.startsWith("[OK]");
            return new Result(ok, MODE_SHIZUKU, out);
        }
        if (RootShell.suBinaryExists() && RootShell.hasRootGranted()) {
            String out = RootShell.execRoot(command);
            boolean ok = out.startsWith("[OK]");
            return new Result(ok, MODE_ROOT, out);
        }
        return new Result(false, MODE_NONE,
                "[DENIED] 当前既没有可用的 Shizuku，也没有已授权的 root。\n"
                + "请先启动 Shizuku 并授权，或在面具管理器里允许本应用。"
                + "传统面具的 su 在 /sbin/su。");
    }

    /**
     * 把本地文件从标准输入交给特权命令。
     * 调用方用它把安装包送进 /data/local/tmp，系统安装器才能读取。
     */
    public static Result runWithStdin(String command, java.io.File input, long timeoutMs) {
        if (input == null || !input.isFile()) {
            return new Result(false, currentMode(), "[ERROR] 缺少要传入的文件");
        }
        if (StellarPrivilegeHelper.isReady()) {
            String out = StellarPrivilegeHelper.execWithStdin(command, input, timeoutMs);
            return new Result(out.startsWith("[OK]"), MODE_STELLAR, out);
        }
        if (ShizukuHelper.isReady()) {
            String out = ShizukuHelper.execWithStdin(command, input, timeoutMs);
            return new Result(out.startsWith("[OK]"), MODE_SHIZUKU, out);
        }
        if (RootShell.suBinaryExists() && RootShell.hasRootGranted()) {
            String out = RootShell.execRootWithStdin(command, input);
            return new Result(out.startsWith("[OK]"), MODE_ROOT, out);
        }
        return new Result(false, MODE_NONE,
                "[DENIED] 当前既没有可用的 Shizuku，也没有已授权的 root。\n"
                + "请先启动 Shizuku 并授权，或在面具管理器里允许本应用。"
                + "传统面具的 su 在 /sbin/su。");
    }

    /**
     * Execute a command entered by the user after a strict script preflight.
     * Commands used internally by the app continue to use run().
     */
    public static Result runUserCommand(String command) {
        RuntimeScriptGuard.Result check =
            RuntimeScriptGuard.preflightCommand(null, command);
        if (check.blocked) {
            StringBuilder output = new StringBuilder("[BLOCKED] 运行前检查未通过\n");
            output.append(check.reason);
            if (check.path != null && !check.path.isEmpty()) {
                output.append("\n脚本：").append(check.path);
            }
            if (check.sha256 != null && !check.sha256.isEmpty()) {
                output.append("\nSHA-256：").append(check.sha256);
            }
            return new Result(false, "脚本拦截", output.toString());
        }
        return run(command);
    }

    /** 生成「无提权」时的引导提示。 */
    public static String noPrivilegeHint() {
        return "当前状态：" + currentMode() + "\n"
                + "Shizuku / Stellar：" + ShizukuHelper.statusText() + "\n"
                + "Stellar：" + StellarPrivilegeHelper.statusText() + "\n"
                + "Root：" + RootShell.statusLine() + "\n\n"
                + "冻结 / 停止 / 清除数据 / 卸载他应用都需要上面任意一种通道。";
    }
}

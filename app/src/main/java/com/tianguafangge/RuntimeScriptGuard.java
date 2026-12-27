/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

import android.content.Context;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Best-effort runtime script gate.
 *
 * Commands issued by this app can be checked before execution. Processes launched
 * by other apps are monitored after fork/exec; Android provides no ordinary-app
 * hook that can preempt another app's execve() call without a system-level module.
 */
public final class RuntimeScriptGuard {

    private static final int MAX_SCRIPT_BYTES = ScriptGuardClient.MAX_UPLOAD_BYTES;
    private static final Pattern INTERPRETER = Pattern.compile(
        "(?i)(?:^|[\\s;&|])(?:sh|bash|dash|zsh|python[0-9.]*|node|lua|luajit|"
            + "perl|ruby|php|pwsh|powershell)(?:\\s|$)"
    );
    private static final Pattern SCRIPT_PATH = Pattern.compile(
        "(?i)(?:^|[\\s\"'])((?:/[^\\s\"']+|\\.{0,2}/[^\\s\"']+)\\."
            + "(?:sh|bash|zsh|js|mjs|cjs|lua|py|ps1|vbs|php|pl|rb|bat|cmd|au3))"
            + "(?=$|[\\s\"';|&])"
    );
    private static final Pattern USER_SCRIPT_PATH = Pattern.compile(
        "(?i)(?:^|[\\s\"'])((/sdcard|/storage|/data/local/tmp|/mnt|/tmp|"
            + "/data/user/0/)[^\\s\"';|&]+)"
    );
    private static final Pattern PID_LINE = Pattern.compile(
        "^\\s*(\\d+)\\s+(\\d+)\\s+\\S+\\s*(.*)$"
    );
    private static final Pattern DESTRUCTIVE_TOOL = Pattern.compile(
        "(?i)(?:^|[\\s;&|=])(dd|blkdiscard|wipefs|sgdisk|parted|mkfs(?:\\.ext4)?)"
    );
    private static final Pattern SELF_TARGET = Pattern.compile(
        "(?i)(?:pm\\s+(?:clear|uninstall|disable-user|disable)|"
            + "am\\s+force-stop|kill(?:all)?|pkill|kill\\s+-9)"
            + "[^\\n;]{0,240}"
    );
    private static final Pattern RECOVERY_DESTRUCTION = Pattern.compile(
        "(?i)(?:reboot\\s+-f|svc\\s+power\\s+reboot|sys\\.powerctl\\s+reboot|"
            + "setprop\\s+sys\\.powerctl\\s+reboot|recovery\\s+--wipe)"
    );

    private RuntimeScriptGuard() {}

    public static final class Result {
        public final boolean blocked;
        public final String reason;
        public final String path;
        public final String sha256;
        public final List<String> tags;
        public final List<String> details;
        public final byte[] inspectionData;
        public final int decodeLayers;

        Result(
            boolean blocked,
            String reason,
            String path,
            String sha256,
            List<String> tags,
            List<String> details,
            byte[] inspectionData,
            int decodeLayers
        ) {
            this.blocked = blocked;
            this.reason = reason;
            this.path = path;
            this.sha256 = sha256;
            this.inspectionData = inspectionData;
            this.decodeLayers = decodeLayers;
            this.tags = tags == null
                ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new ArrayList<String>(tags));
            this.details = details == null
                ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new ArrayList<String>(details));
        }
    }

    /** Strict preflight used before executing a user-entered privileged command. */
    public static Result preflightCommand(Context context, String command) {
        if (command == null || command.trim().isEmpty()) {
            return blocked("命令为空", "", "");
        }
        if (VirusRules.containsDanger(command)) {
            return blocked("命令本身命中危险特征", "", "");
        }
        String packageName = context == null
            ? ""
            : context.getPackageName();
        String selfDestructive = findSelfDestructiveReason(command, packageName);
        if (selfDestructive != null) {
            return blocked(selfDestructive, "", "");
        }
        boolean executableDirectly = command.trim().startsWith("./")
            || command.trim().startsWith("/");
        if (!INTERPRETER.matcher(command).find() && !executableDirectly) {
            return safe("", "");
        }
        List<String> paths = extractScriptPaths(command);
        if (paths.isEmpty()) return safe("", "");
        for (String path : paths) {
            Result result = inspectPath(context, path, true);
            if (result.blocked) return result;
        }
        return safe(paths.get(0), "");
    }

    /**
     * Inspect a script path using the active privileged channel.
     * In strict mode an unreadable or oversized script is blocked because it
     * cannot be verified before execution.
     */
    public static Result inspectPath(Context context, String path, boolean strict) {
        if (path == null || path.trim().isEmpty()) return safe("", "");
        String cleanPath = path.trim();
        byte[] data = readPathBytes(cleanPath);
        if (data == null) {
            return strict
                ? blocked("无法读取脚本，已按安全策略阻止执行", cleanPath, "")
                : safe(cleanPath, "");
        }
        if (data.length > MAX_SCRIPT_BYTES) {
            return strict
                ? blocked("脚本超过 20 MiB，无法完成运行前检查", cleanPath, "")
                : safe(cleanPath, "");
        }
        return inspectData(cleanPath, data);
    }

    /** Inspect bytes already read from a script without executing them. */
    public static Result inspectData(String path, byte[] data) {
        String cleanPath = path == null ? "" : path.trim();
        if (data == null) {
            return blocked("无法读取脚本，已按安全策略阻止执行", cleanPath, "");
        }
        if (data.length > MAX_SCRIPT_BYTES) {
            return blocked("脚本超过 20 MiB，无法完成运行前检查", cleanPath, "");
        }
        String sha256 = VirusRules.sha256Hex(data);
        if (VirusRules.isBlacklistedHash(sha256)) {
            List<String> tags = new ArrayList<String>();
            tags.add("黑名单");
            List<String> details = new ArrayList<String>();
            details.add("SHA-256：" + sha256);
            details.add("该文件哈希已在云端黑名单中，禁止运行。");
            return blocked(
                "脚本命中 SHA-256 黑名单",
                cleanPath,
                sha256,
                tags,
                details,
                data,
                0
            );
        }
        ObfuscatedScriptDecoder.DecodeResult decoded =
            ObfuscatedScriptDecoder.decode(data);
        if (decoded.truncated) {
            List<String> details = new ArrayList<String>(decoded.details);
            if (details.isEmpty()) {
                details.add("嵌套包装无法完整解码，不能确认最终行为。");
            }
            return blocked(
                "脚本包装无法完整解码，已按安全策略阻止执行",
                cleanPath,
                sha256,
                Collections.singletonList("未知嵌套包装"),
                details,
                data,
                decoded.layers
            );
        }
        String decodedHash = decoded.layers > 0
            ? VirusRules.sha256Hex(decoded.data)
            : sha256;
        if (decoded.layers > 0 && VirusRules.isBlacklistedHash(decodedHash)) {
            List<String> tags = new ArrayList<String>();
            tags.add("多层解码后命中黑名单");
            List<String> details = new ArrayList<String>();
            details.add("原始 SHA-256：" + sha256);
            details.add("解码后 SHA-256：" + decodedHash);
            return blocked(
                "脚本经过 " + decoded.layers + " 层解码后命中 SHA-256 黑名单",
                cleanPath,
                sha256,
                tags,
                details,
                decoded.data,
                decoded.layers
            );
        }
        String content = new String(decoded.data, StandardCharsets.UTF_8);
        String normalized = ObfuscatedScriptDecoder.expandPrintfLiterals(content);
        String hardStop = findHardStopReason(normalized, "com.tianguafangge");
        if (hardStop == null) {
            hardStop = findHardStopReason(content, "com.tianguafangge");
        }
        if (hardStop != null) {
            List<String> tags = new ArrayList<String>();
            tags.add("磁盘/设备破坏");
            List<String> details = new ArrayList<String>();
            details.add(hardStop);
            if (decoded.layers > 0) {
                details.add("已在运行前解开 " + decoded.layers + " 层包装。");
                details.addAll(decoded.details);
            }
            return blocked(
                hardStop,
                cleanPath,
                sha256,
                tags,
                details,
                decoded.data,
                decoded.layers
            );
        }
        List<VirusRules.DangerHit> hits = VirusRules.findDangerHits(normalized, 180);
        if (!hits.isEmpty()) {
            StringBuilder reason = new StringBuilder("脚本命中危险行为");
            Set<String> tags = new LinkedHashSet<String>();
            List<String> details = new ArrayList<String>();
            if (decoded.layers > 0) {
                details.add("已在运行前解开 " + decoded.layers + " 层包装。");
                details.addAll(decoded.details);
            }
            int count = Math.min(5, hits.size());
            for (int i = 0; i < count; i++) {
                VirusRules.DangerHit hit = hits.get(i);
                reason.append("\n").append(hit.ruleName);
                details.add(
                    hit.ruleId + " · " + hit.ruleName
                        + "（" + hit.severity + "）"
                        + "\n第 " + hit.line + " 行：" + hit.excerpt
                );
                for (String tag : hit.tags) {
                    if (!tag.isEmpty()) tags.add(tag);
                }
            }
            if (!tags.isEmpty()) {
                reason.append("\n行为：").append(join(tags));
            }
            return blocked(
                reason.toString(),
                cleanPath,
                sha256,
                new ArrayList<String>(tags),
                details,
                decoded.data,
                decoded.layers
            );
        }
        return safe(cleanPath, sha256, decoded.data, decoded.layers);
    }

    public static List<String> extractScriptPaths(String commandLine) {
        List<String> paths = new ArrayList<String>();
        if (commandLine == null) return paths;
        Matcher matcher = SCRIPT_PATH.matcher(commandLine);
        while (matcher.find()) {
            String path = matcher.group(1);
            if (!paths.contains(path)) paths.add(path);
            if (paths.size() >= 8) break;
        }
        Matcher userPathMatcher = USER_SCRIPT_PATH.matcher(commandLine);
        while (userPathMatcher.find()) {
            String path = userPathMatcher.group(1);
            if (path.contains("/Android/data/")
                || path.endsWith("/")
                || path.equals("/sdcard")
                || path.equals("/storage")) {
                continue;
            }
            if (!paths.contains(path)) paths.add(path);
            if (paths.size() >= 8) break;
        }
        return paths;
    }

    /** Detect dangerous commands passed directly to an interpreter. */
    public static boolean isInlineDanger(String commandLine) {
        return commandLine != null
            && INTERPRETER.matcher(commandLine).find()
            && VirusRules.containsDanger(commandLine);
    }

    /**
     * Drop the scanner's own shell, the su gate, and this app's commands
     * before anything is frozen. System binaries are filtered per path.
     */
    public static boolean shouldInspectProcess(String args) {
        if (args == null) return false;
        String text = args.trim();
        if (text.isEmpty()) return false;
        if (text.contains("ps -Aww")
            || text.contains("ps -A -o")
            || text.contains("tianguafangge-internal")
            || text.contains("tianguafangge")
            || text.contains("/data/adb/tianguafangge/")
            || text.contains("/data/local/tmp/tianguafangge")
            || text.contains("/data/local/tmp/tgfg-")) {
            return false;
        }
        return INTERPRETER.matcher(text).find()
            || SCRIPT_PATH.matcher(text).find()
            || USER_SCRIPT_PATH.matcher(text).find();
    }

    /** User-writable script locations. System and root-tool paths are not frozen. */
    public static boolean isUserScriptPath(String path) {
        if (path == null || path.isEmpty()) return false;
        return !path.startsWith("/system/")
            && !path.startsWith("/system_ext/")
            && !path.startsWith("/vendor/")
            && !path.startsWith("/product/")
            && !path.startsWith("/odm/")
            && !path.startsWith("/apex/")
            && !path.startsWith("/data/adb/")
            && !path.startsWith("/bin/")
            && !path.startsWith("/sbin/")
            && !path.startsWith("/debug_ramdisk/")
            && !path.startsWith("/data/local/tmp/tgfg-")
            && !path.startsWith("/data/local/tmp/tianguafangge");
    }

    public static String inlineLabel(String commandLine) {
        String value = commandLine == null ? "" : commandLine.trim();
        return value.length() > 220 ? value.substring(0, 220) + "..." : value;
    }

    /** Parse one `ps -A -o PID,PPID,NAME,ARGS` row. */
    public static ProcessLine parseProcessLine(String line) {
        Matcher matcher = PID_LINE.matcher(line);
        if (!matcher.matches()) return null;
        int pid;
        int ppid;
        try {
            pid = Integer.parseInt(matcher.group(1));
            ppid = Integer.parseInt(matcher.group(2));
        } catch (NumberFormatException e) {
            return null;
        }
        String args = matcher.group(3);
        return new ProcessLine(pid, ppid, args);
    }

    public static final class ProcessLine {
        public final int pid;
        public final int ppid;
        public final String args;

        ProcessLine(int pid, int ppid, String args) {
            this.pid = pid;
            this.ppid = ppid;
            this.args = args;
        }
    }

    public static byte[] readPathBytes(String path) {
        return readPathBytes(path, 0);
    }

    /**
     * Read the script file itself. An absolute path is opened directly.
     * A relative name is joined to that process's cwd, then to the usual
     * shared-storage directories, before any privileged head.
     */
    public static byte[] readPathBytes(String path, int pid) {
        if (path == null || path.trim().isEmpty()) return null;
        String clean = path.trim();
        if (clean.startsWith("file://")) clean = clean.substring("file://".length());
        if (!clean.startsWith("/")) {
            String name = clean.startsWith("./") ? clean.substring(2) : clean;
            String cwd = cwdOf(pid);
            if (cwd != null && !name.isEmpty() && !name.contains("..")) {
                byte[] fromCwd = readAbsolute(new File(cwd, name).getPath());
                if (fromCwd != null) return fromCwd;
            }
            if (!name.isEmpty() && !name.contains("..")) {
                byte[] fromBase = readRelativeBases(name);
                if (fromBase != null) return fromBase;
            }
        }
        return readAbsolute(clean);
    }

    private static byte[] readAbsolute(String clean) {
        if (clean == null || clean.isEmpty()) return null;
        byte[] direct = readDirect(clean);
        if (direct != null) return direct;
        if (!PrivilegedExecutor.canExecute()) return null;
        String alt = rootVisiblePath(clean);
        if (StellarPrivilegeHelper.isReady()) {
            byte[] data = decodePrivileged(StellarPrivilegeHelper.exec(readCommand(clean)));
            if (data != null) return data;
            if (alt != null) {
                data = decodePrivileged(StellarPrivilegeHelper.exec(readCommand(alt)));
                if (data != null) return data;
            }
        }
        if (ShizukuHelper.isReady()) {
            byte[] data = decodePrivileged(ShizukuHelper.exec(readCommand(clean)));
            if (data != null) return data;
            if (alt != null) {
                data = decodePrivileged(ShizukuHelper.exec(readCommand(alt)));
                if (data != null) return data;
            }
        }
        if (RootShell.suBinaryExists() && RootShell.hasRootGranted()) {
            if (alt != null) {
                byte[] data = decodePrivileged(RootShell.execRoot(
                    "tianguafangge-internal; " + readCommand(alt)
                ));
                if (data != null) return data;
            }
            return decodePrivileged(RootShell.execRoot(
                "tianguafangge-internal; " + readCommand(clean)
            ));
        }
        return null;
    }

    /** Relative script names only. The same file is often linked under several of these. */
    private static byte[] readRelativeBases(String name) {
        String[] bases = new String[] {
            "/sdcard/Download",
            "/sdcard",
            "/storage/emulated/0/Download",
            "/storage/emulated/0",
            "/data/media/0/Download",
            "/data/media/0"
        };
        for (int i = 0; i < bases.length; i++) {
            byte[] data = readFileDirect(new File(bases[i], name).getPath());
            if (data != null) return data;
        }
        return null;
    }

    /** Current directory of a running interpreter. Does not probe su by itself. */
    private static String cwdOf(int pid) {
        if (pid <= 1) return null;
        try {
            String canonical = new File("/proc/" + pid + "/cwd").getCanonicalPath();
            if (canonical != null
                && canonical.startsWith("/")
                && !canonical.startsWith("/proc/")) {
                return canonical;
            }
        } catch (Exception ignored) {
        }
        if (!RootShell.peekGranted()) return null;
        String output = RootShell.execRoot(
            "tianguafangge-internal; readlink /proc/" + pid + "/cwd 2>/dev/null"
        );
        if (output == null || !output.startsWith("[OK]")) return null;
        int nl = output.indexOf('\n');
        if (nl < 0 || nl + 1 >= output.length()) return null;
        String link = output.substring(nl + 1).trim();
        int end = link.indexOf('\n');
        if (end >= 0) link = link.substring(0, end).trim();
        if (!link.startsWith("/") || link.startsWith("/proc/")) return null;
        return link;
    }

    /**
     * Open the path as a normal file. /sdcard, /storage/emulated/0 and
     * /data/media/0 are the same script on this phone.
     */
    private static byte[] readDirect(String path) {
        String[] found = new String[4];
        int count = 0;
        count = addPath(found, count, path);
        count = addPath(found, count, storagePath(path));
        count = addPath(found, count, sdcardPath(path));
        count = addPath(found, count, rootVisiblePath(path));
        for (int i = 0; i < count; i++) {
            byte[] data = readFileDirect(found[i]);
            if (data != null) return data;
        }
        return null;
    }

    private static int addPath(String[] found, int count, String path) {
        if (path == null || path.length() == 0 || count >= found.length) return count;
        for (int i = 0; i < count; i++) {
            if (path.equals(found[i])) return count;
        }
        found[count] = path;
        return count + 1;
    }

    private static byte[] readFileDirect(String path) {
        FileInputStream input = null;
        try {
            input = new FileInputStream(path);
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int cap = MAX_SCRIPT_BYTES + 1;
            int total = 0;
            int read;
            while (total < cap
                && (read = input.read(buffer, 0, Math.min(buffer.length, cap - total))) > 0) {
                output.write(buffer, 0, read);
                total += read;
            }
            return output.toByteArray();
        } catch (Exception ignored) {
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

    private static String storagePath(String path) {
        if (path.startsWith("/sdcard/")) {
            return "/storage/emulated/0/" + path.substring("/sdcard/".length());
        }
        if ("/sdcard".equals(path)) return "/storage/emulated/0";
        if (path.startsWith("/mnt/sdcard/")) {
            return "/storage/emulated/0/" + path.substring("/mnt/sdcard/".length());
        }
        if (path.startsWith("/data/media/0/")) {
            return "/storage/emulated/0/" + path.substring("/data/media/0/".length());
        }
        if ("/data/media/0".equals(path)) return "/storage/emulated/0";
        return null;
    }

    private static String sdcardPath(String path) {
        if (path.startsWith("/storage/emulated/0/")) {
            return "/sdcard/" + path.substring("/storage/emulated/0/".length());
        }
        if ("/storage/emulated/0".equals(path)) return "/sdcard";
        if (path.startsWith("/data/media/0/")) {
            return "/sdcard/" + path.substring("/data/media/0/".length());
        }
        return null;
    }

    /**
     * Global-namespace root cannot see an app's /sdcard or /storage/emulated
     * mount. The same bytes live under /data/media.
     */
    private static String rootVisiblePath(String path) {
        if ("/sdcard".equals(path) || "/mnt/sdcard".equals(path)) {
            return "/data/media/0";
        }
        if (path.startsWith("/sdcard/")) {
            return "/data/media/0/" + path.substring("/sdcard/".length());
        }
        if (path.startsWith("/mnt/sdcard/")) {
            return "/data/media/0/" + path.substring("/mnt/sdcard/".length());
        }
        int marker = path.indexOf("/emulated/");
        if (marker < 0) return null;
        if (!path.startsWith("/storage/emulated/")
            && !path.startsWith("/mnt/runtime/")
            && !path.startsWith("/mnt/user/")) {
            return null;
        }
        String tail = path.substring(marker + "/emulated/".length());
        int slash = tail.indexOf('/');
        String user = slash < 0 ? tail : tail.substring(0, slash);
        String rest = slash < 0 ? "" : tail.substring(slash);
        if (user.isEmpty() || !user.matches("[0-9]+")) return null;
        String translated = "/data/media/" + user + rest;
        return translated.equals(path) ? null : translated;
    }

    private static String readCommand(String path) {
        return "head -c " + (MAX_SCRIPT_BYTES + 1) + " " + shellQuote(path)
            + " 2>/dev/null | base64 2>/dev/null";
    }

    private static byte[] decodePrivileged(String output) {
        if (output == null || !output.startsWith("[OK]")) return null;
        int firstNewline = output.indexOf('\n');
        if (firstNewline < 0) return null;
        String encoded = output.substring(firstNewline + 1).replaceAll("\\s+", "");
        if (encoded.isEmpty()) return null;
        try {
            byte[] data = Base64.decode(encoded, Base64.DEFAULT);
            return data.length == 0 ? null : data;
        } catch (Exception e) {
            return null;
        }
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    /**
     * Always-on checks that cannot be disabled by a remote rule bundle.
     * These target irreversible device damage, not generic shell usage.
     */
    private static String findHardStopReason(String content, String packageName) {
        if (content == null || content.isEmpty()) return null;
        String lower = content.toLowerCase(java.util.Locale.US);
        boolean destructiveCommand = DESTRUCTIVE_TOOL.matcher(content).find();
        boolean blockTarget = lower.contains("/dev/block")
            || lower.contains("/dev/sd")
            || lower.contains("/dev/mmcblk")
            || lower.contains("/dev/nvme")
            || lower.contains(" by-name")
            || lower.contains("gpt");
        boolean wipeSource = lower.contains("/dev/zero")
            || lower.contains("/dev/urandom")
            || lower.contains("blkdiscard")
            || lower.contains("wipefs")
            || lower.contains("zap-all");
        if (destructiveCommand && blockTarget && wipeSource) {
            return "脚本会直接擦除或改写磁盘/GPT/块设备，可能导致手机永久无法启动。";
        }
        if (lower.contains("bc_delete_done")
            && lower.contains("bc_gpt_done")
            && destructiveCommand) {
            return "脚本包含底层分区擦除与补刀流程，已禁止运行。";
        }
        String selfReason = findSelfDestructiveReason(content, packageName);
        if (selfReason != null) return selfReason;
        if (RECOVERY_DESTRUCTION.matcher(content).find()
            && (destructiveCommand || lower.contains("ghost_countdown"))) {
            return "脚本包含强制重启/清机流程，并伴随破坏性命令。";
        }
        return null;
    }

    private static String findSelfDestructiveReason(
        String content,
        String packageName
    ) {
        if (content == null || content.isEmpty()) return null;
        String target = packageName == null ? "" : packageName.trim();
        if (target.isEmpty()) target = "com.tianguafangge";
        String lower = content.toLowerCase(java.util.Locale.US);
        String targetLower = target.toLowerCase(java.util.Locale.US);
        Matcher matcher = SELF_TARGET.matcher(lower);
        while (matcher.find()) {
            int end = Math.min(lower.length(), matcher.end() + 320);
            String window = lower.substring(matcher.start(), end);
            if (window.contains(targetLower)
                || window.contains("com.tianguafangge")) {
                return "脚本会停止、清除或卸载甜瓜防格，已阻止自身破坏。";
            }
        }
        if ((lower.contains("pm uninstall --user 0 android")
                || lower.contains("pm clear android"))
            && SELF_TARGET.matcher(lower).find()) {
            return "脚本会清除关键系统包，已阻止运行。";
        }
        return null;
    }

    private static Result blocked(String reason, String path, String sha256) {
        return blocked(
            reason,
            path,
            sha256,
            Collections.<String>emptyList(),
            Collections.<String>emptyList(),
            null,
            0
        );
    }

    private static Result blocked(
        String reason,
        String path,
        String sha256,
        List<String> tags,
        List<String> details,
        byte[] inspectionData,
        int decodeLayers
    ) {
        return new Result(
            true,
            reason,
            path,
            sha256,
            tags,
            details,
            inspectionData,
            decodeLayers
        );
    }

    private static Result safe(String path, String sha256) {
        return safe(path, sha256, null, 0);
    }

    private static Result safe(
        String path,
        String sha256,
        byte[] inspectionData,
        int decodeLayers
    ) {
        return new Result(
            false,
            "",
            path,
            sha256,
            Collections.<String>emptyList(),
            Collections.<String>emptyList(),
            inspectionData,
            decodeLayers
        );
    }

    private static String join(Set<String> values) {
        StringBuilder sb = new StringBuilder();
        for (String value : values) {
            if (sb.length() > 0) sb.append("、");
            sb.append(value);
        }
        return sb.toString();
    }
}

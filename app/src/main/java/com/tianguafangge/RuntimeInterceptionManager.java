/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.widget.Toast;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Runtime script interception coordinator.
 *
 * A newly observed interpreter process is frozen before the script is read.
 * Safe scripts are resumed automatically. Dangerous or unverifiable scripts
 * remain frozen until the user chooses allow or block.
 */
public final class RuntimeInterceptionManager {

    private static final String TAG = "TFJ-RuntimeGuard";
    private static final String ALERT_CHANNEL = "guard_alerts";
    private static final long APPROVED_PATH_MS = 2 * 60 * 1000L;
    private static final long SAFE_HASH_MS = 5 * 60 * 1000L;
    private static final long BLOCKED_HASH_MS = 10 * 60 * 1000L;
    private static final int MAX_PROMPT_QUEUE = 12;

    private static final Object LOCK = new Object();
    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final ExecutorService workers = Executors.newFixedThreadPool(2);
    private static final Set<String> processing = new HashSet<String>();
    private static final Map<String, Long> approvedHashes =
        new ConcurrentHashMap<String, Long>();
    private static final Map<Integer, Long> safePids =
        new ConcurrentHashMap<Integer, Long>();
    private static final Map<String, Long> safeHashes =
        new ConcurrentHashMap<String, Long>();
    private static final Map<String, Long> blockedHashes =
        new ConcurrentHashMap<String, Long>();
    private static final Map<Integer, Long> blockedPids =
        new ConcurrentHashMap<Integer, Long>();
    private static final ArrayDeque<Interception> promptQueue =
        new ArrayDeque<Interception>();

    private static Context appContext;
    private static Interception currentPrompt;

    private RuntimeInterceptionManager() {}

    public static final class Interception {
        public final int rootPid;
        public final int[] processIds;
        public final String path;
        public final RuntimeScriptGuard.Result local;
        public final ScriptGuardClient.ScanResult cloud;
        public final boolean dangerous;
        public final String sha256;
        public final boolean inline;
        public String blockStatus = "";

        Interception(
            int rootPid,
            int[] processIds,
            String path,
            RuntimeScriptGuard.Result local,
            ScriptGuardClient.ScanResult cloud,
            boolean dangerous,
            String sha256,
            boolean inline
        ) {
            this.rootPid = rootPid;
            this.processIds = processIds;
            this.path = path;
            this.local = local;
            this.cloud = cloud;
            this.dangerous = dangerous;
            this.sha256 = sha256 == null ? "" : sha256;
            this.inline = inline;
        }

        public String displayText() {
            StringBuilder text = new StringBuilder();
            text.append("脚本已暂停，尚未继续运行。\n\n");
            text.append("文件：").append(path).append("\n");
            text.append("根进程 PID：").append(rootPid)
                .append("（已冻结 ").append(processIds.length).append(" 个进程）\n");
            if (!sha256.isEmpty()) {
                text.append("SHA-256：").append(sha256).append("\n");
            }
            text.append("\n为什么判定危险：\n");
            if (local != null && local.blocked) {
                text.append(local.reason).append("\n");
            }
            if (cloud != null) {
                if (cloud.online) {
                    text.append("云端：")
                        .append(cloud.dangerous ? "发现危险行为" : "未发现已知危险")
                        .append("（").append(cloud.riskLevel).append("，")
                        .append(cloud.riskScore).append(" 分）\n");
                    if (cloud.dangerous && !cloud.tags.isEmpty()) {
                        text.append("行为标签：").append(join(cloud.tags)).append("\n");
                    }
                    if (cloud.dangerous && !cloud.ruleDetails.isEmpty()) {
                        text.append("命中规则：\n");
                        int count = Math.min(5, cloud.ruleDetails.size());
                        for (int i = 0; i < count; i++) {
                            text.append("· ").append(cloud.ruleDetails.get(i)).append("\n");
                        }
                    }
                } else {
                    text.append("云端复核不可用：")
                        .append(cloud.error == null ? "未知错误" : cloud.error)
                        .append("\n");
                }
            }
            if (local != null && !local.details.isEmpty()) {
                text.append("\n本地证据：\n");
                int count = Math.min(5, local.details.size());
                for (int i = 0; i < count; i++) {
                    text.append("· ").append(local.details.get(i)).append("\n");
                }
            }
            return text.toString();
        }
    }

    public static void review(
        Context context,
        RuntimeScriptGuard.ProcessLine process,
        String path
    ) {
        reviewInternal(context, process, path, false, null);
    }

    public static void reviewInline(
        Context context,
        RuntimeScriptGuard.ProcessLine process,
        String commandLine
    ) {
        reviewInternal(
            context,
            process,
            "[内联命令] " + RuntimeScriptGuard.inlineLabel(commandLine),
            true,
            commandLine.getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    private static void reviewInternal(
        Context context,
        RuntimeScriptGuard.ProcessLine process,
        String path,
        boolean inline,
        byte[] inlineData
    ) {
        if (context == null || process == null || path == null || path.isEmpty()) return;
        if (!PrivilegedExecutor.canExecute()) return;
        final Context c = context.getApplicationContext();
        appContext = c;

        Long blockedPidUntil = blockedPids.get(process.pid);
        if (blockedPidUntil != null
            && blockedPidUntil.longValue() > System.currentTimeMillis()) {
            silentKill(process.pid, new int[]{process.pid});
            return;
        }
        Long safeUntil = safePids.get(process.pid);
        if (safeUntil != null && safeUntil.longValue() > System.currentTimeMillis()) {
            return;
        }
        final String key = process.pid + "|" + path;
        synchronized (LOCK) {
            if (!processing.add(key)) return;
        }

        final int[] tree = collectProcessTree(process.pid);
        Log.i(TAG, "freezing runtime tree root=" + process.pid
            + " pids=" + tree.length + " path=" + path);
        if (tree.length == 0) {
            synchronized (LOCK) {
                processing.remove(key);
            }
            return;
        }

        // Freeze parent first, then all descendants discovered before the stop.
        runSignal("STOP", tree, false);

        workers.execute(new Runnable() {
            @Override
            public void run() {
                byte[] data = inline
                    ? inlineData
                    : RuntimeScriptGuard.readPathBytes(path);
                RuntimeScriptGuard.Result local =
                    RuntimeScriptGuard.inspectData(path, data);

                ScriptGuardClient.ScanResult cloud = null;
                boolean dangerous = local.blocked;
                String sha256 = local.sha256;

                if (WhitelistStore.isAllowed(c, sha256, path)) {
                    blockedHashes.remove(sha256);
                    runSignal("CONT", tree, false);
                    safePids.put(
                        process.pid,
                        System.currentTimeMillis() + SAFE_HASH_MS
                    );
                    synchronized (LOCK) {
                        processing.remove(key);
                    }
                    Log.i(TAG, "local whitelist resumed: " + path);
                    return;
                }

                Long blockedUntil = blockedHashes.get(sha256);
                if (blockedUntil != null
                    && blockedUntil.longValue() > System.currentTimeMillis()) {
                    rememberBlockedHash(sha256);
                    rememberBlockedPids(tree);
                    forceKillTree(process.pid, tree);
                    synchronized (LOCK) {
                        processing.remove(key);
                    }
                    Log.i(TAG, "blocked hash killed silently: " + path);
                    return;
                }

                synchronized (LOCK) {
                    Long approvedUntil = approvedHashes.get(sha256);
                    if (approvedUntil != null
                        && approvedUntil.longValue() > System.currentTimeMillis()) {
                        runSignal("CONT", tree, false);
                        safePids.put(
                            process.pid,
                            System.currentTimeMillis() + SAFE_HASH_MS
                        );
                        processing.remove(key);
                        return;
                    }
                }

                if (data != null && data.length > 0 && data.length <= ScriptGuardClient.MAX_UPLOAD_BYTES) {
                    boolean cachedSafe;
                    synchronized (LOCK) {
                        Long until = safeHashes.get(sha256);
                        cachedSafe = until != null
                            && until.longValue() > System.currentTimeMillis();
                    }
                    if (!cachedSafe) {
                        cloud = ScriptGuardClient.scanForRuntime(data, basename(path));
                        if (cloud.online) {
                            dangerous = dangerous || cloud.dangerous;
                            if (!cloud.dangerous && !local.blocked) {
                                safeHashes.put(
                                    sha256,
                                    System.currentTimeMillis() + SAFE_HASH_MS
                                );
                            }
                        }
                    } else {
                        cloud = safeCloudResult();
                    }
                }

                if (!dangerous) {
                    runSignal("CONT", tree, false);
                    safePids.put(
                        process.pid,
                        System.currentTimeMillis() + SAFE_HASH_MS
                    );
                    synchronized (LOCK) {
                        processing.remove(key);
                    }
                    Log.i(TAG, "safe script resumed: " + path);
                    return;
                }

                Log.w(TAG, "dangerous script frozen: " + path
                    + " localBlocked=" + local.blocked
                    + " cloudDanger=" + (cloud != null && cloud.dangerous));
                final Interception interception = new Interception(
                    process.pid,
                    tree,
                    path,
                    local,
                    cloud,
                    true,
                    sha256,
                    inline
                );
                enqueue(interception);
            }
        });
    }

    private static ScriptGuardClient.ScanResult safeCloudResult() {
        ScriptGuardClient.ScanResult result = new ScriptGuardClient.ScanResult();
        result.online = true;
        result.dangerous = false;
        result.riskLevel = "safe";
        result.riskScore = 0;
        return result;
    }

    private static void enqueue(final Interception interception) {
        synchronized (LOCK) {
            if (promptQueue.size() >= MAX_PROMPT_QUEUE) {
                rememberBlocked(interception);
                forceKillTree(interception.rootPid, interception.processIds);
                processing.remove(interception.rootPid + "|" + interception.path);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        toast("待处理危险脚本过多，已自动终止最新进程");
                    }
                });
                return;
            }
            promptQueue.addLast(interception);
        }
        main.post(new Runnable() {
            @Override
            public void run() {
                showNextPrompt();
            }
        });
    }

    public static void showCurrentPromptIfNeeded(final Context context) {
        if (context == null) return;
        appContext = context.getApplicationContext();
        main.post(new Runnable() {
            @Override
            public void run() {
                if (currentPrompt != null) {
                    showPrompt(currentPrompt);
                } else {
                    showNextPrompt();
                }
            }
        });
    }

    private static void showNextPrompt() {
        if (currentPrompt != null) return;
        while (true) {
            Interception candidate;
            synchronized (LOCK) {
                candidate = promptQueue.pollFirst();
                if (candidate == null) {
                    currentPrompt = null;
                    return;
                }
                Long hashUntil = blockedHashes.get(candidate.sha256);
                Long pidUntil = blockedPids.get(candidate.rootPid);
                long now = System.currentTimeMillis();
                if ((hashUntil != null && hashUntil.longValue() > now)
                    || (pidUntil != null && pidUntil.longValue() > now)) {
                    forceKillTree(candidate.rootPid, candidate.processIds);
                    processing.remove(candidate.rootPid + "|" + candidate.path);
                    continue;
                }
                currentPrompt = candidate;
            }
            break;
        }
        if (currentPrompt == null || appContext == null) return;
        showPrompt(currentPrompt);
    }

    private static void showPrompt(final Interception interception) {
        if (appContext == null) return;
        boolean shown = RuntimeDecisionOverlay.showDanger(
            appContext,
            interception,
            new RuntimeDecisionOverlay.Listener() {
                @Override
                public void onAllow() {
                    allow(interception);
                }

                @Override
                public void onBlock() {
                    block(interception);
                }

                @Override
                public void onDelete() {
                    deleteFile(interception);
                }

                @Override
                public void onKeep() {
                    keepFile(interception);
                }
            }
        );
        Log.i(TAG, "runtime decision overlay shown=" + shown
            + " path=" + interception.path);
        if (!shown) {
            postOverlayFallback(interception);
        }
    }

    private static void allow(Interception interception) {
        RuntimeDecisionOverlay.dismiss();
        blockedHashes.remove(interception.sha256);
        blockedPids.remove(interception.rootPid);
        runSignal("CONT", interception.processIds, false);
        approvedHashes.put(
            interception.sha256,
            System.currentTimeMillis() + APPROVED_PATH_MS
        );
        safePids.put(
            interception.rootPid,
            System.currentTimeMillis() + SAFE_HASH_MS
        );
        toast("已放行，脚本继续运行");
        finishPrompt(interception);
    }

    private static void block(final Interception interception) {
        rememberBlocked(interception);
        interception.blockStatus = "正在终止整棵进程树…";
        showBlockedDecision(interception);
        workers.execute(new Runnable() {
            @Override
            public void run() {
                final boolean killed = forceKillTree(
                    interception.rootPid,
                    interception.processIds
                );
                interception.blockStatus = killed
                    ? "进程树已终止"
                    : "进程树可能仍在运行，将继续静默追杀";
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        if (currentPrompt == interception) {
                            showBlockedDecision(interception);
                        }
                    }
                });
            }
        });
    }

    private static void showBlockedDecision(final Interception interception) {
        RuntimeDecisionOverlay.showBlocked(
            appContext,
            interception,
            new RuntimeDecisionOverlay.Listener() {
                @Override
                public void onAllow() {
                }

                @Override
                public void onBlock() {
                }

                @Override
                public void onDelete() {
                    deleteFile(interception);
                }

                @Override
                public void onKeep() {
                    keepFile(interception);
                }
            }
        );
    }

    private static void keepFile(Interception interception) {
        rememberBlocked(interception);
        RuntimeDecisionOverlay.dismiss();
        toast("已拦截，正在强制终止进程，文件已保留");
        finishPrompt(interception);
        workers.execute(new Runnable() {
            @Override
            public void run() {
                forceKillTree(interception.rootPid, interception.processIds);
            }
        });
    }

    private static void deleteFile(final Interception interception) {
        rememberBlocked(interception);
        if (interception.inline) {
            RuntimeDecisionOverlay.dismiss();
            finishPrompt(interception);
            toast("内联命令没有可删除的脚本文件，进程已拦截");
            return;
        }
        workers.execute(new Runnable() {
            @Override
            public void run() {
                forceKillTree(interception.rootPid, interception.processIds);
                final boolean deleted = deletePathStrong(interception.path);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        toast(deleted
                            ? "脚本文件已删除"
                            : "删除失败，已停止重复弹窗，请检查 root/ADB 授权");
                        RuntimeDecisionOverlay.dismiss();
                        finishPrompt(interception);
                    }
                });
            }
        });
    }

    private static void finishPrompt(Interception interception) {
        synchronized (LOCK) {
            processing.remove(interception.rootPid + "|" + interception.path);
            if (currentPrompt == interception) currentPrompt = null;
        }
        main.post(new Runnable() {
            @Override
            public void run() {
                showNextPrompt();
            }
        });
    }

    private static void silentKill(final int rootPid, final int[] knownPids) {
        final String key = "silent|" + rootPid;
        synchronized (LOCK) {
            if (!processing.add(key)) return;
        }
        workers.execute(new Runnable() {
            @Override
            public void run() {
                forceKillTree(rootPid, knownPids);
                synchronized (LOCK) {
                    processing.remove(key);
                }
            }
        });
    }

    private static void rememberBlocked(Interception interception) {
        rememberBlockedHash(interception.sha256);
        rememberBlockedPids(interception.processIds);
    }

    private static void rememberBlockedHash(String sha256) {
        if (sha256 == null || sha256.length() != 64) return;
        blockedHashes.put(
            sha256.toLowerCase(),
            System.currentTimeMillis() + BLOCKED_HASH_MS
        );
    }

    private static void rememberBlockedPids(int[] processIds) {
        if (processIds == null) return;
        long until = System.currentTimeMillis() + BLOCKED_HASH_MS;
        for (int pid : processIds) {
            if (pid > 1) blockedPids.put(pid, until);
        }
    }

    private static boolean forceKillTree(int rootPid, int[] knownPids) {
        Set<Integer> targets = new LinkedHashSet<Integer>();
        if (knownPids != null) {
            for (int pid : knownPids) {
                if (pid > 1) targets.add(pid);
            }
        }
        if (rootPid > 1) targets.add(rootPid);

        for (int attempt = 0; attempt < 3; attempt++) {
            int[] discovered = collectProcessTree(rootPid);
            for (int pid : discovered) targets.add(pid);
            int[] current = new int[targets.size()];
            int index = 0;
            for (int pid : targets) current[index++] = pid;
            runSignal("KILL", current, true);

            if (!isProcessAlive(rootPid)) return true;
            if (attempt == 1 && RootShell.suBinaryExists() && RootShell.hasRootGranted()) {
                StringBuilder command = new StringBuilder("kill -KILL");
                for (int i = current.length - 1; i >= 0; i--) {
                    command.append(' ').append(current[i]);
                }
                command.append(" 2>/dev/null; true");
                RootShell.execRoot(command.toString());
            }
            try {
                Thread.sleep(120L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return !isProcessAlive(rootPid);
    }

    private static boolean isProcessAlive(int pid) {
        if (pid <= 1) return false;
        PrivilegedExecutor.Result result = PrivilegedExecutor.run(
            "if [ -d /proc/" + pid + " ]; then echo ALIVE; else echo GONE; fi",
            2500L
        );
        return result.output.contains("ALIVE");
    }

    private static boolean deletePathStrong(String path) {
        String quoted = shellQuote(path);
        PrivilegedExecutor.Result shell = PrivilegedExecutor.run(
            "rm -f -- " + quoted
                + " 2>/dev/null; if [ -e " + quoted + " ]; then echo EXISTS; else echo GONE; fi",
            5000L
        );
        if (shell.output.contains("GONE")) return true;

        if (RootShell.suBinaryExists() && RootShell.hasRootGranted()) {
            String root = RootShell.execRoot(
                "chattr -i " + quoted + " 2>/dev/null; rm -f -- " + quoted
                    + " 2>/dev/null; if [ -e " + quoted + " ]; then echo EXISTS; else echo GONE; fi"
            );
            if (root.contains("GONE")) return true;
        }
        return false;
    }

    private static int[] collectProcessTree(int rootPid) {
        PrivilegedExecutor.Result listing =
            PrivilegedExecutor.run("ps -A -o PID,PPID 2>/dev/null");
        if (!listing.success) return new int[]{rootPid};

        Map<Integer, List<Integer>> children =
            new HashMap<Integer, List<Integer>>();
        String[] lines = listing.output.split("\n");
        for (String line : lines) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 2) continue;
            try {
                int pid = Integer.parseInt(parts[0]);
                int ppid = Integer.parseInt(parts[1]);
                List<Integer> values = children.get(ppid);
                if (values == null) {
                    values = new ArrayList<Integer>();
                    children.put(ppid, values);
                }
                values.add(pid);
            } catch (NumberFormatException ignored) {
            }
        }

        List<Integer> ordered = new ArrayList<Integer>();
        Set<Integer> seen = new LinkedHashSet<Integer>();
        ArrayDeque<Integer> queue = new ArrayDeque<Integer>();
        queue.add(rootPid);
        while (!queue.isEmpty() && ordered.size() < 128) {
            int pid = queue.removeFirst();
            if (!seen.add(pid)) continue;
            ordered.add(pid);
            List<Integer> values = children.get(pid);
            if (values != null) queue.addAll(values);
        }
        int[] result = new int[ordered.size()];
        for (int i = 0; i < ordered.size(); i++) result[i] = ordered.get(i);
        return result;
    }

    private static PrivilegedExecutor.Result runSignal(
        String signal,
        int[] processIds,
        boolean childrenFirst
    ) {
        if (processIds == null || processIds.length == 0) {
            return new PrivilegedExecutor.Result(false, PrivilegedExecutor.currentMode(), "");
        }
        StringBuilder command = new StringBuilder("kill -").append(signal);
        if (childrenFirst) {
            for (int i = processIds.length - 1; i >= 0; i--) {
                command.append(' ').append(processIds[i]);
            }
        } else {
            for (int pid : processIds) command.append(' ').append(pid);
        }
        command.append(" 2>/dev/null; true");
        return PrivilegedExecutor.run(command.toString());
    }

    private static void postOverlayFallback(Interception interception) {
        Context c = appContext;
        if (c == null) return;
        NotificationManager manager =
            (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                ALERT_CHANNEL,
                "脚本运行拦截",
                NotificationManager.IMPORTANCE_HIGH
            );
            manager.createNotificationChannel(channel);
        }
        Intent intent = new Intent(c, MainActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pending = PendingIntent.getActivity(
            c,
            8100 + interception.rootPid,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(c, ALERT_CHANNEL);
        } else {
            builder = new Notification.Builder(c);
        }
        builder.setContentTitle("危险脚本已暂停")
            .setContentText("缺少悬浮窗权限，请打开甜瓜防格处理")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setStyle(new Notification.BigTextStyle().bigText(interception.displayText()))
            .setContentIntent(pending)
            .setAutoCancel(true);
        manager.notify(8100 + interception.rootPid, builder.build());
        Log.w(TAG, "overlay unavailable; script remains frozen: " + interception.path);
    }

    private static String basename(String path) {
        if (path == null) return "script";
        int slash = path.lastIndexOf('/');
        return slash >= 0 ? path.substring(slash + 1) : path;
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String join(List<String> values) {
        StringBuilder sb = new StringBuilder();
        for (String value : values) {
            if (sb.length() > 0) sb.append("、");
            sb.append(value);
        }
        return sb.toString();
    }

    private static void toast(final String text) {
        if (appContext == null) return;
        main.post(new Runnable() {
            @Override
            public void run() {
                Toast.makeText(appContext, text, Toast.LENGTH_LONG).show();
            }
        });
    }
}

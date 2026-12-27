/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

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
    private static final Map<String, Long> allowedLaunches =
        new ConcurrentHashMap<String, Long>();
    private static final ArrayDeque<Interception> promptQueue =
        new ArrayDeque<Interception>();
    private static final Map<String, DecisionSlot> hookWaits =
        new ConcurrentHashMap<String, DecisionSlot>();

    private static Context appContext;
    private static Interception currentPrompt;

    private RuntimeInterceptionManager() {}

    /** One LSPosed call waits on this. The hook does not choose the result. */
    static final class DecisionSlot {
        private final CountDownLatch latch = new CountDownLatch(1);
        private final AtomicBoolean done = new AtomicBoolean();
        private volatile String decision = "DENY";

        void complete(String value) {
            if (!done.compareAndSet(false, true)) return;
            if ("ALLOW".equals(value)) decision = "ALLOW";
            latch.countDown();
        }

        String await() {
            try {
                latch.await(180000L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            return decision;
        }
    }

    public static final class Interception {
        public final int rootPid;
        public final int[] processIds;
        public final String path;
        public final RuntimeScriptGuard.Result local;
        public final ScriptGuardClient.ScanResult cloud;
        public final boolean dangerous;
        public final String sha256;
        public final boolean inline;
        public final boolean waitingShell;
        public final String verdictToken;
        public DecisionSlot slot;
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
            this(
                rootPid,
                processIds,
                path,
                local,
                cloud,
                dangerous,
                sha256,
                inline,
                false,
                ""
            );
        }

        Interception(
            int rootPid,
            int[] processIds,
            String path,
            RuntimeScriptGuard.Result local,
            ScriptGuardClient.ScanResult cloud,
            boolean dangerous,
            String sha256,
            boolean inline,
            boolean waitingShell,
            String verdictToken
        ) {
            this.rootPid = rootPid;
            this.processIds = processIds;
            this.path = path;
            this.local = local;
            this.cloud = cloud;
            this.dangerous = dangerous;
            this.sha256 = sha256 == null ? "" : sha256;
            this.inline = inline;
            this.waitingShell = waitingShell;
            this.verdictToken = verdictToken == null ? "" : verdictToken;
        }

        public String displayText() {
            StringBuilder text = new StringBuilder();
            if (slot != null) {
                text.append("脚本还没开始跑。内容已交回甜瓜，由应用判断。\n\n");
            } else if (waitingShell) {
                text.append("脚本还没开始跑，先等你确认。\n");
                text.append("MT 管理器和它的 root 进程已一起冻结（")
                    .append(processIds.length).append(" 个）。\n\n");
            } else {
                text.append("脚本已暂停，尚未继续运行。\n\n");
            }
            text.append("文件：").append(path).append("\n");
            if (slot != null) {
                text.append("调用进程 PID：").append(rootPid).append("\n");
            } else if (!waitingShell) {
                text.append("根进程 PID：").append(rootPid)
                    .append("（已冻结 ").append(processIds.length).append(" 个进程）\n");
            } else {
                text.append("等待中的 su PID：").append(rootPid).append("\n");
            }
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

    /**
     * A root su is already waiting and has not exec'd the script yet.
     * Allow writes a verdict; it does not send SIGCONT.
     */
    public static void reviewWaitingShell(
        Context context,
        final int pid,
        String kind,
        String subject,
        String command,
        final String token
    ) {
        if (context == null || pid <= 1 || token == null || token.isEmpty()) {
            MtShellHook.writeVerdict(pid, "DENY", token);
            return;
        }
        final Context c = context.getApplicationContext();
        appContext = c;
        final boolean inline = !"file".equals(kind);
        final String path = inline
            ? "[内联命令] " + RuntimeScriptGuard.inlineLabel(command)
            : subject;
        final String key = "gate|" + pid + "|" + path;
        synchronized (LOCK) {
            if (!processing.add(key)) return;
        }
        final byte[] inlineData = command == null
            ? new byte[0]
            : command.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        final String launchMarker = inline ? (command == null ? "" : command) : path;
        if (recentlyAllowedLaunch(launchMarker) || recentlyAllowedLaunch(path)) {
            MtShellHook.writeVerdict(pid, "ALLOW", token);
            synchronized (LOCK) {
                processing.remove(key);
            }
            return;
        }
        final int[] frozen = freezeTargets(c, pid);
        workers.execute(new Runnable() {
            @Override
            public void run() {
                runSignal("STOP", frozen, false);
                try {
                    byte[] data = inline
                        ? inlineData
                        : MtShellHook.takeScriptBody(c, pid);
                    if (!inline && data == null) {
                        data = RuntimeScriptGuard.readPathBytes(path, pid);
                    }
                    RuntimeScriptGuard.Result local =
                        RuntimeScriptGuard.inspectData(path, data);
                    ScriptGuardClient.ScanResult cloud = null;
                    boolean dangerous = local.blocked;
                    String sha256 = local.sha256;
                    if (WhitelistStore.isAllowed(c, sha256, path)) {
                        noteAllowedLaunch(launchMarker);
                        MtShellHook.writeVerdict(pid, "ALLOW", token);
                        runSignal("CONT", frozen, false);
                        safePids.put(pid, System.currentTimeMillis() + SAFE_HASH_MS);
                        synchronized (LOCK) {
                            processing.remove(key);
                        }
                        return;
                    }
                    Long blockedUntil = blockedHashes.get(sha256);
                    if (blockedUntil != null
                        && blockedUntil.longValue() > System.currentTimeMillis()) {
                        MtShellHook.writeVerdict(pid, "DENY", token);
                        forceKillTree(pid, frozen);
                        synchronized (LOCK) {
                            processing.remove(key);
                        }
                        return;
                    }
                    synchronized (LOCK) {
                        Long approvedUntil = approvedHashes.get(sha256);
                        if (approvedUntil != null
                            && approvedUntil.longValue() > System.currentTimeMillis()) {
                            noteAllowedLaunch(launchMarker);
                            MtShellHook.writeVerdict(pid, "ALLOW", token);
                            runSignal("CONT", frozen, false);
                            safePids.put(pid, System.currentTimeMillis() + SAFE_HASH_MS);
                            processing.remove(key);
                            return;
                        }
                    }
                    if (data != null && data.length > 0
                        && data.length <= ScriptGuardClient.MAX_UPLOAD_BYTES) {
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
                        noteAllowedLaunch(launchMarker);
                        MtShellHook.writeVerdict(pid, "ALLOW", token);
                        runSignal("CONT", frozen, false);
                        safePids.put(pid, System.currentTimeMillis() + SAFE_HASH_MS);
                        synchronized (LOCK) {
                            processing.remove(key);
                        }
                        return;
                    }
                    enqueue(new Interception(
                        pid,
                        frozen,
                        path,
                        local,
                        cloud,
                        true,
                        sha256,
                        inline,
                        true,
                        token
                    ));
                } catch (Throwable error) {
                    Log.e(TAG, "su gate review failed", error);
                    MtShellHook.writeVerdict(pid, "DENY", token);
                    forceKillTree(pid, frozen);
                    synchronized (LOCK) {
                        processing.remove(key);
                    }
                }
            }
        });
    }

    /**
     * Bytes already read by the LSPosed hook, in the caller's namespace.
     * Returns ALLOW or DENY. Does not decide inside the hook.
     */
    public static String reviewSupplied(
        Context context,
        int pid,
        String kind,
        String subject,
        String command,
        byte[] supplied
    ) {
        if (context == null || !ScriptGate.isActive()) return "ALLOW";
        final Context c = context.getApplicationContext();
        appContext = c;
        final boolean inline = !"file".equals(kind);
        final String path = inline
            ? "[内联命令] " + RuntimeScriptGuard.inlineLabel(command)
            : (subject == null ? "" : subject);
        final String launchMarker = inline ? (command == null ? "" : command) : path;
        if (recentlyAllowedLaunch(launchMarker) || recentlyAllowedLaunch(path)) {
            return "ALLOW";
        }
        final String flightKey = launchMarker.length() > 180
            ? launchMarker.substring(0, 180)
            : launchMarker;
        DecisionSlot slot = new DecisionSlot();
        DecisionSlot existing = hookWaits.putIfAbsent(flightKey, slot);
        if (existing != null) return existing.await();
        try {
            byte[] data = supplied;
            if (data == null && inline && command != null) {
                data = command.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            }
            if (data == null && !inline) {
                data = readFromCallerNamespace(pid, subject);
                if (data == null) data = RuntimeScriptGuard.readPathBytes(subject, pid);
            }
            RuntimeScriptGuard.Result local = RuntimeScriptGuard.inspectData(path, data);
            boolean dangerous = local.blocked;
            String sha256 = local.sha256;
            if (WhitelistStore.isAllowed(c, sha256, path)) {
                noteAllowedLaunch(launchMarker);
                slot.complete("ALLOW");
                return "ALLOW";
            }
            Long blockedUntil = blockedHashes.get(sha256);
            if (blockedUntil != null
                && blockedUntil.longValue() > System.currentTimeMillis()) {
                slot.complete("DENY");
                silentKill(pid, new int[]{pid});
                return "DENY";
            }
            synchronized (LOCK) {
                Long approvedUntil = approvedHashes.get(sha256);
                if (approvedUntil != null
                    && approvedUntil.longValue() > System.currentTimeMillis()) {
                    noteAllowedLaunch(launchMarker);
                    slot.complete("ALLOW");
                    return "ALLOW";
                }
            }
            ScriptGuardClient.ScanResult cloud = null;
            if (data != null && data.length > 0
                && data.length <= ScriptGuardClient.MAX_UPLOAD_BYTES) {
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
                noteAllowedLaunch(launchMarker);
                safePids.put(pid, System.currentTimeMillis() + SAFE_HASH_MS);
                slot.complete("ALLOW");
                return "ALLOW";
            }
            Interception item = new Interception(
                pid,
                new int[0],
                path,
                local,
                cloud,
                true,
                sha256,
                inline,
                true,
                ""
            );
            item.slot = slot;
            enqueue(item);
            return slot.await();
        } catch (Throwable error) {
            Log.e(TAG, "lsposed review failed", error);
            slot.complete("DENY");
            return "DENY";
        } finally {
            hookWaits.remove(flightKey, slot);
        }
    }

    private static byte[] readFromCallerNamespace(int pid, String path) {
        if (pid <= 1 || path == null || !path.startsWith("/")) return null;
        return RuntimeScriptGuard.readPathBytes("/proc/" + pid + "/root" + path);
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

        final int[] tree = freezeTargets(c, process.pid);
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
                    : RuntimeScriptGuard.readPathBytes(path, process.pid);
                RuntimeScriptGuard.Result local =
                    RuntimeScriptGuard.inspectData(path, data);

                ScriptGuardClient.ScanResult cloud = null;
                boolean dangerous = local.blocked;
                String sha256 = local.sha256;

                if (WhitelistStore.isAllowed(c, sha256, path)) {
                    blockedHashes.remove(sha256);
                    noteAllowedLaunch(path);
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
                        noteAllowedLaunch(path);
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
                    noteAllowedLaunch(path);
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

    /** Remember a script the user or the scanner already released, so ps does not freeze it again. */
    public static void noteAllowedLaunch(String marker) {
        if (marker == null) return;
        String value = marker.trim();
        if (value.startsWith("[内联命令]")) {
            value = value.substring("[内联命令]".length()).trim();
        }
        value = value.replace('\n', ' ').replace('\r', ' ');
        if (value.length() > 180) value = value.substring(0, 180);
        value = value.trim();
        if (value.isEmpty()) return;
        allowedLaunches.put(value, System.currentTimeMillis() + SAFE_HASH_MS);
    }

    public static boolean recentlyAllowedLaunch(String args) {
        if (args == null || args.isEmpty() || allowedLaunches.isEmpty()) return false;
        long now = System.currentTimeMillis();
        boolean allowed = false;
        for (Map.Entry<String, Long> entry : allowedLaunches.entrySet()) {
            Long until = entry.getValue();
            if (until == null || until.longValue() < now) {
                allowedLaunches.remove(entry.getKey());
                continue;
            }
            if (!allowed && args.contains(entry.getKey())) allowed = true;
        }
        return allowed;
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
                completeSlot(interception, "DENY");
                rememberBlocked(interception);
                if (interception.waitingShell) {
                    MtShellHook.writeVerdict(
                        interception.rootPid,
                        "DENY",
                        interception.verdictToken
                    );
                }
                forceKillTree(interception.rootPid, interception.processIds);
                processing.remove(processingKey(interception));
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
                    completeSlot(candidate, "DENY");
                    if (candidate.waitingShell) {
                        MtShellHook.writeVerdict(
                            candidate.rootPid,
                            "DENY",
                            candidate.verdictToken
                        );
                    }
                    forceKillTree(candidate.rootPid, candidate.processIds);
                    processing.remove(processingKey(candidate));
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
        noteAllowedLaunch(interception.path);
        if (interception.waitingShell) {
            MtShellHook.writeVerdict(
                interception.rootPid,
                "ALLOW",
                interception.verdictToken
            );
        }
        runSignal("CONT", interception.processIds, false);
        approvedHashes.put(
            interception.sha256,
            System.currentTimeMillis() + APPROVED_PATH_MS
        );
        completeSlot(interception, "ALLOW");
        safePids.put(
            interception.rootPid,
            System.currentTimeMillis() + SAFE_HASH_MS
        );
        toast(interception.waitingShell ? "已放行，脚本开始运行" : "已放行，脚本继续运行");
        finishPrompt(interception);
    }

    private static void block(final Interception interception) {
        completeSlot(interception, "DENY");
        rememberBlocked(interception);
        if (interception.waitingShell) {
            MtShellHook.writeVerdict(
                interception.rootPid,
                "DENY",
                interception.verdictToken
            );
            interception.blockStatus = "正在停掉 MT 管理器…";
        } else {
            interception.blockStatus = "正在终止整棵进程树…";
        }
        showBlockedDecision(interception);
        workers.execute(new Runnable() {
            @Override
            public void run() {
                final boolean killed = forceKillTree(
                    interception.rootPid,
                    interception.processIds
                );
                interception.blockStatus = killed
                    ? (interception.waitingShell
                        ? "MT 管理器已停掉"
                        : "进程树已终止")
                    : "进程可能仍在运行，将继续静默追杀";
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
        completeSlot(interception, "DENY");
        rememberBlocked(interception);
        RuntimeDecisionOverlay.dismiss();
        toast("已拦截，正在强制终止进程，文件已保留");
        finishPrompt(interception);
        if (interception.waitingShell) {
            MtShellHook.writeVerdict(
                interception.rootPid,
                "DENY",
                interception.verdictToken
            );
        }
        workers.execute(new Runnable() {
            @Override
            public void run() {
                forceKillTree(interception.rootPid, interception.processIds);
            }
        });
    }

    private static void deleteFile(final Interception interception) {
        completeSlot(interception, "DENY");
        rememberBlocked(interception);
        if (interception.inline) {
            if (interception.waitingShell) {
                MtShellHook.writeVerdict(
                    interception.rootPid,
                    "DENY",
                    interception.verdictToken
                );
            }
            RuntimeDecisionOverlay.dismiss();
            finishPrompt(interception);
            toast("内联命令没有可删除的脚本文件，进程已拦截");
            workers.execute(new Runnable() {
                @Override
                public void run() {
                    forceKillTree(interception.rootPid, interception.processIds);
                }
            });
            return;
        }
        workers.execute(new Runnable() {
            @Override
            public void run() {
                if (interception.waitingShell) {
                    MtShellHook.writeVerdict(
                        interception.rootPid,
                        "DENY",
                        interception.verdictToken
                    );
                }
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

    private static void completeSlot(Interception interception, String decision) {
        if (interception != null && interception.slot != null) {
            interception.slot.complete(decision);
        }
    }

    private static String processingKey(Interception interception) {
        String prefix = interception.waitingShell ? "gate|" : "";
        return prefix + interception.rootPid + "|" + interception.path;
    }

    private static void finishPrompt(Interception interception) {
        synchronized (LOCK) {
            processing.remove(processingKey(interception));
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
            forceStopMtPackages();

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
        forceStopMtPackages();
        return !isProcessAlive(rootPid);
    }

    private static final String[] MT_PACKAGES = {
        "bin.mt.plus",
        "bin.mt.plus.canary",
        "bin.mt.termex"
    };

    /**
     * Script pid tree plus every MT Manager process. MT runs the script in
     * the app and in the root helper {@code mtio}, so stopping one child
     * leaves the rest running.
     */
    private static int[] freezeTargets(Context context, int rootPid) {
        LinkedHashSet<Integer> ids = new LinkedHashSet<Integer>();
        if (rootPid > 1) {
            for (int pid : collectProcessTree(rootPid)) {
                if (pid > 1) ids.add(pid);
            }
        }
        for (int pid : mtManagerPids(context)) {
            if (pid > 1) ids.add(pid);
        }
        ids.remove(android.os.Process.myPid());
        int[] result = new int[ids.size()];
        int index = 0;
        for (Integer pid : ids) result[index++] = pid;
        return result;
    }

    private static int[] mtManagerPids(Context context) {
        Set<Integer> uids = new HashSet<Integer>();
        if (context != null) {
            PackageManager pm = context.getPackageManager();
            for (String packageName : MT_PACKAGES) {
                try {
                    uids.add(pm.getPackageUid(packageName, 0));
                } catch (Throwable ignored) {
                }
            }
        }
        int myUid = android.os.Process.myUid();
        PrivilegedExecutor.Result listing = PrivilegedExecutor.run(
            "ps -Aww -o PID,PPID,UID,ARGS 2>/dev/null",
            4000L
        );
        if (!listing.success) return new int[0];
        List<int[]> rows = new ArrayList<int[]>();
        List<Boolean> seeds = new ArrayList<Boolean>();
        String[] lines = listing.output.split("\n");
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            String[] parts = trimmed.split("\\s+", 4);
            if (parts.length < 3) continue;
            int pid;
            int ppid;
            int uid;
            try {
                pid = Integer.parseInt(parts[0]);
                ppid = Integer.parseInt(parts[1]);
                uid = Integer.parseInt(parts[2]);
            } catch (NumberFormatException ignored) {
                continue;
            }
            if (pid <= 1 || uid == myUid) continue;
            String args = parts.length > 3 ? parts[3] : "";
            if (args.contains("tianguafangge")) continue;
            boolean manager = uids.contains(uid)
                || args.startsWith("mtio")
                || args.contains("@bin.mt.plus")
                || args.contains("@bin.mt.termex")
                || args.contains("@bin.mt.plus.canary");
            rows.add(new int[]{pid, ppid});
            seeds.add(manager);
        }
        Map<Integer, List<Integer>> children = new HashMap<Integer, List<Integer>>();
        LinkedHashSet<Integer> roots = new LinkedHashSet<Integer>();
        for (int i = 0; i < rows.size(); i++) {
            int pid = rows.get(i)[0];
            int ppid = rows.get(i)[1];
            if (seeds.get(i)) roots.add(pid);
            List<Integer> values = children.get(ppid);
            if (values == null) {
                values = new ArrayList<Integer>();
                children.put(ppid, values);
            }
            values.add(pid);
        }
        LinkedHashSet<Integer> ordered = new LinkedHashSet<Integer>();
        ArrayDeque<Integer> queue = new ArrayDeque<Integer>(roots);
        while (!queue.isEmpty() && ordered.size() < 256) {
            int pid = queue.removeFirst();
            if (!ordered.add(pid)) continue;
            List<Integer> values = children.get(pid);
            if (values != null) queue.addAll(values);
        }
        int[] result = new int[ordered.size()];
        int index = 0;
        for (Integer pid : ordered) result[index++] = pid;
        return result;
    }

    private static void forceStopMtPackages() {
        PrivilegedExecutor.run(
            "tianguafangge-internal; "
                + "am force-stop bin.mt.plus; "
                + "am force-stop bin.mt.plus.canary; "
                + "am force-stop bin.mt.termex; "
                + "true",
            8000L
        );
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

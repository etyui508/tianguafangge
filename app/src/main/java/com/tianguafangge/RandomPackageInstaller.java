/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/**
 * First-run installer for the independently packaged random-package build.
 *
 * Android cannot change an APK's manifest package after it has been signed.
 * The app therefore ships a separately built companion APK whose package id is
 * generated once at build time. Installing it requires Shizuku, Stellar or root.
 */
final class RandomPackageInstaller {

    static final String PREFIX = "com.tianguafangge.r";
    private static final String PREFS = "random_package_setup";
    private static final String KEY_CHOICE = "choice";
    private static final String CHOICE_STANDARD = "standard";
    private static final String CHOICE_INSTALLED = "random-installed";
    private static final String ASSET_NAME = "tianguafangge-random.apk";
    private static final String APK_NAME = "tianguafangge-random.apk";
    static final String STAGE_PATH = "/data/local/tmp/tgfg-random-install.apk";
    private static volatile boolean staging;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private RandomPackageInstaller() {}

    interface Callback {
        void onFinished(boolean success, String message);
    }

    static boolean shouldPrompt(Context context) {
        if (context.getPackageName().startsWith(PREFIX)) return false;
        String choice = preferences(context).getString(KEY_CHOICE, "");
        return choice == null || choice.isEmpty();
    }

    /** 安装进行中时，运行拦截不要把本次安装命令当成外来脚本。 */
    static boolean isOwnStagingCommand(String args) {
        return staging && args != null && args.contains(STAGE_PATH);
    }

    static void chooseStandard(Context context) {
        preferences(context).edit()
            .putString(KEY_CHOICE, CHOICE_STANDARD)
            .apply();
    }

    static void installBundled(final Context context, final Callback callback) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final Result result = installNow(context);
                MAIN.post(new Runnable() {
                    @Override
                    public void run() {
                        callback.onFinished(result.success, result.message);
                    }
                });
            }
        }, "tfj-random-package-install").start();
    }

    private static Result installNow(Context context) {
        File apk = null;
        try {
            apk = extractAsset(context);
            PackageInfo archive = context.getPackageManager()
                .getPackageArchiveInfo(apk.getAbsolutePath(), 0);
            if (archive == null
                || archive.packageName == null
                || !archive.packageName.startsWith(PREFIX)) {
                return failed("随机包名安装包校验失败：包名不符合预期。");
            }
            // 应用私有目录在存储隔离下能被打开，但系统安装器无法把它当成 APK 解析。
            // 先把字节经提权通道写入 /data/local/tmp，再从那里安装。
            long size = apk.length();
            String command = "rm -f -- " + shellQuote(STAGE_PATH)
                + " && cat > " + shellQuote(STAGE_PATH)
                + " && chmod 644 " + shellQuote(STAGE_PATH)
                + " && test \"$(stat -c %s " + shellQuote(STAGE_PATH) + ")\" = " + size
                + " && pm install --user 0 -r -g -t " + shellQuote(STAGE_PATH);
            staging = true;
            PrivilegedExecutor.Result result =
                PrivilegedExecutor.runWithStdin(command, apk, 120000L);
            String output = result.output == null ? "" : result.output.trim();
            if (!result.success
                || (!output.contains("Success")
                    && !output.toLowerCase().contains("success"))) {
                return failed(
                    "随机包名副本安装失败。\n通道："
                        + result.mode + "\n" + tail(output, 1200)
                );
            }
            preferences(context).edit()
                .putString(KEY_CHOICE, CHOICE_INSTALLED)
                .apply();
            boolean opened = openInstalledPackage(context, archive.packageName);
            return new Result(
                true,
                "随机包名副本已安装：" + archive.packageName
                    + (opened ? "\n正在打开副本。" : "\n请从桌面启动新副本。")
            );
        } catch (Exception error) {
            String message = error.getMessage();
            return failed(
                "随机包名副本安装异常："
                    + (message == null || message.isEmpty()
                        ? error.getClass().getSimpleName()
                        : message)
            );
        } finally {
            staging = false;
            try {
                PrivilegedExecutor.run(
                    "rm -f -- " + shellQuote(STAGE_PATH),
                    5000L
                );
            } catch (Throwable ignored) {
            }
            if (apk != null) {
                try {
                    PrivilegedExecutor.run(
                        "rm -f -- " + shellQuote(apk.getAbsolutePath()),
                        5000L
                    );
                } catch (Throwable ignored) {
                }
                if (apk.exists()) apk.delete();
            }
        }
    }

    private static File extractAsset(Context context) throws Exception {
        File directory = context.getExternalFilesDir("random-installer");
        if (directory == null) directory = context.getFilesDir();
        if (directory == null || (!directory.exists() && !directory.mkdirs())) {
            throw new IllegalStateException("无法创建随机安装包目录");
        }
        File target = new File(directory, APK_NAME);
        File temporary = new File(directory, APK_NAME + ".tmp");
        InputStream input = context.getAssets().open(ASSET_NAME);
        FileOutputStream output = new FileOutputStream(temporary);
        byte[] buffer = new byte[16384];
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
        }
        input.close();
        output.flush();
        output.getFD().sync();
        output.close();
        if (target.exists() && !target.delete()) {
            throw new IllegalStateException("无法替换旧随机包名安装包");
        }
        if (!temporary.renameTo(target)) {
            throw new IllegalStateException("无法保存随机包名安装包");
        }
        return target;
    }

    private static boolean openInstalledPackage(Context context, String packageName) {
        PackageManager manager = context.getPackageManager();
        for (int attempt = 0; attempt < 8; attempt++) {
            Intent launch = manager.getLaunchIntentForPackage(packageName);
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    context.startActivity(launch);
                    return true;
                } catch (Exception ignored) {
                }
            }
            try {
                Thread.sleep(250L);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return false;
    }

    private static Result failed(String message) {
        return new Result(false, message);
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String tail(String value, int maximum) {
        if (value.length() <= maximum) return value;
        return value.substring(value.length() - maximum);
    }

    private static final class Result {
        final boolean success;
        final String message;

        Result(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }
}

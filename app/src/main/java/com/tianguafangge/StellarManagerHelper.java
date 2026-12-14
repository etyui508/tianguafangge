/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/**
 * Installs or opens the official, unmodified Stellar manager bundled in assets.
 * Stellar remains a separate app and service; embedding it cannot grant ADB/root
 * privileges to this application by itself.
 */
public final class StellarManagerHelper {

    public static final String PACKAGE_NAME = "roro.stellar.manager";
    public static final String ASSET_NAME = "stellar-v1.1-release.apk";
    public static final String EXPECTED_SHA256 =
        "47276b8b9296553cde1e29bd67f925d993b33a4e52bc8e6c78f283691f670856";
    private static final String APK_MIME = "application/vnd.android.package-archive";

    private StellarManagerHelper() {}

    public static boolean isInstalled(Context context) {
        try {
            context.getPackageManager().getPackageInfo(PACKAGE_NAME, 0);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static String installedVersion(Context context) {
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(PACKAGE_NAME, 0);
            return info.versionName == null ? "" : info.versionName;
        } catch (Exception e) {
            return "";
        }
    }

    public static boolean openManager(Context context) {
        try {
            Intent intent = context.getPackageManager()
                .getLaunchIntentForPackage(PACKAGE_NAME);
            if (intent == null) return false;
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Open the Android package installer for the bundled official Stellar APK.
     * Returns null on success, otherwise a user-facing reason.
     */
    public static String installBundled(Context context) {
        try {
            if (isInstalled(context)) {
                return openManager(context) ? "Stellar 已安装，正在打开" : "Stellar 已安装，但无法打开";
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                && !context.getPackageManager().canRequestPackageInstalls()) {
                Intent settings = new Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + context.getPackageName())
                );
                settings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(settings);
                return "请允许甜瓜防格安装应用，然后再次点击安装 Stellar";
            }
            File apk = ensureBundledApk(context);
            if (!EXPECTED_SHA256.equalsIgnoreCase(sha256(apk))) {
                return "内置 Stellar 安装包校验失败，已停止安装";
            }
            Uri uri = BundledApkProvider.uriFor(context);
            Intent install = new Intent(Intent.ACTION_VIEW);
            install.setDataAndType(uri, APK_MIME);
            install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            install.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(install);
            return null;
        } catch (Exception e) {
            return "安装 Stellar 失败：" + safeMessage(e);
        }
    }

    public static File bundledFile(Context context) {
        return new File(new File(context.getFilesDir(), "bundled"), ASSET_NAME);
    }

    private static File ensureBundledApk(Context context) throws Exception {
        File target = bundledFile(context);
        File parent = target.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IllegalStateException("无法创建 Stellar 安装包目录");
        }
        if (target.isFile() && EXPECTED_SHA256.equalsIgnoreCase(sha256(target))) {
            return target;
        }
        File temp = new File(target.getPath() + ".tmp");
        InputStream input = context.getAssets().open(ASSET_NAME);
        FileOutputStream output = new FileOutputStream(temp);
        byte[] buffer = new byte[8192];
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
        }
        input.close();
        output.flush();
        output.getFD().sync();
        output.close();
        if (target.exists() && !target.delete()) {
            throw new IllegalStateException("无法替换旧 Stellar 安装包");
        }
        if (!temp.renameTo(target)) {
            throw new IllegalStateException("无法保存 Stellar 安装包");
        }
        return target;
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        FileInputStream input = new FileInputStream(file);
        byte[] buffer = new byte[8192];
        int read;
        while ((read = input.read(buffer)) != -1) {
            digest.update(buffer, 0, read);
        }
        input.close();
        byte[] bytes = digest.digest();
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            sb.append(String.format("%02x", value & 0xff));
        }
        return sb.toString();
    }

    private static String safeMessage(Exception e) {
        return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    }
}

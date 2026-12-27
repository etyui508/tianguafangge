/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 启动完整性校验：把包名、版本、签名证书 SHA-256 和 APK 文件 SHA-256
 * 发给服务器对白名单。返回 APP_TAMPERED 时由界面层阻断。
 */
public final class AppIntegrityClient {

    private static final String ENDPOINT =
        CloudflareSession.BASE_URL + "/app-verify";
    private static final String DEFAULT_DOWNLOAD_URL =
        "https://xn--dly5e.top/tianguafangge-download.html";

    private AppIntegrityClient() {}

    public static final class Result {
        public boolean verified;
        public boolean tampered;
        public String code = "";
        public String reason = "";
        public String message = "";
        public String downloadUrl = DEFAULT_DOWNLOAD_URL;
    }

    public static Result verify(Context context) {
        Result result = new Result();
        HttpURLConnection connection = null;
        try {
            PackageManager pm = context.getPackageManager();
            PackageInfo info = pm.getPackageInfo(context.getPackageName(), 0);
            String packageName = context.getPackageName();
            String signer = signerSha256(context);
            String apkSha = fileSha256(context.getPackageCodePath());

            JSONObject payload = new JSONObject();
            payload.put("package", packageName);
            payload.put("version_name", info.versionName == null ? "" : info.versionName);
            payload.put("version_code", versionCode(info));
            payload.put("signer_sha256", signer);
            payload.put("apk_sha256", apkSha);

            byte[] body = payload.toString().getBytes(StandardCharsets.UTF_8);
            connection = (HttpURLConnection) new URL(ENDPOINT).openConnection();
            connection.setConnectTimeout(6000);
            connection.setReadTimeout(12000);
            connection.setUseCaches(false);
            connection.setDoOutput(true);
            connection.setRequestMethod("POST");
            connection.setFixedLengthStreamingMode(body.length);
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty(
                "X-API-Key",
                CloudApiCredentials.MOBILE_API_KEY
            );
            connection.setRequestProperty("User-Agent", CloudflareSession.USER_AGENT);
            connection.setRequestProperty("Connection", "close");

            OutputStream out = connection.getOutputStream();
            try {
                out.write(body);
            } finally {
                out.close();
            }

            int status = connection.getResponseCode();
            InputStream stream = status >= 400
                ? connection.getErrorStream()
                : connection.getInputStream();
            String text = stream == null ? "" : readText(stream);
            JSONObject root = text.isEmpty() ? new JSONObject() : new JSONObject(text);

            result.code = root.optString("code", "");
            result.reason = root.optString("reason", "");
            result.message = root.optString("message", "");
            String downloadUrl = root.optString("download_url", "");
            if (!downloadUrl.isEmpty()) {
                result.downloadUrl = downloadUrl;
            }
            if (status == HttpURLConnection.HTTP_OK && root.optBoolean("ok", false)) {
                result.verified = true;
            } else if ("APP_TAMPERED".equals(result.code)) {
                result.tampered = true;
            }
            return result;
        } catch (Exception e) {
            // 网络失败/解析失败不算篡改，交给界面层按“未知”处理。
            result.message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return result;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    static String signerSha256(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo info = pm.getPackageInfo(
                    context.getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES
                );
                if (info.signingInfo == null) return "";
                signatures = info.signingInfo.getApkContentsSigners();
            } else {
                PackageInfo info = pm.getPackageInfo(
                    context.getPackageName(),
                    PackageManager.GET_SIGNATURES
                );
                signatures = info.signatures;
            }
            if (signatures == null || signatures.length == 0) return "";
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return toHex(digest.digest(signatures[0].toByteArray()));
        } catch (Exception e) {
            return "";
        }
    }

    private static long versionCode(PackageInfo info) throws Exception {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Method method = PackageInfo.class.getMethod("getLongVersionCode");
            return ((Long) method.invoke(info));
        }
        return info.versionCode;
    }

    static String fileSha256(String path) {
        InputStream in = null;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            in = new FileInputStream(new File(path));
            byte[] buffer = new byte[16 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
            return toHex(digest.digest());
        } catch (Exception e) {
            return "";
        } finally {
            if (in != null) {
                try { in.close(); } catch (Exception ignored) {}
            }
        }
    }

    private static String toHex(byte[] data) {
        StringBuilder out = new StringBuilder(data.length * 2);
        for (byte b : data) {
            out.append(Character.forDigit((b >> 4) & 0xF, 16));
            out.append(Character.forDigit(b & 0xF, 16));
        }
        return out.toString();
    }

    private static String readText(InputStream stream) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = stream.read(buffer)) != -1) out.write(buffer, 0, read);
        return out.toString("UTF-8");
    }
}

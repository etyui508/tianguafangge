/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * Signed, server-controlled feature switches. All optional features default off.
 */
public final class RemoteConfigClient {

    private static final String ENDPOINT =
        CloudflareSession.BASE_URL + "/app-config";
    private static final String CACHE_FILE = "scriptguard_feature_config.json";
    private static final String PREFS = "scriptguard_features";
    private static final String PREF_LAST_CHECK = "last_check";
    private static final int MAX_BUNDLE_BYTES = 256 * 1024;
    private static final long CHECK_INTERVAL_MS = 15 * 60 * 1000L;

    private static volatile JSONObject features = new JSONObject();
    private static volatile String configVersion = "";

    private RemoteConfigClient() {}

    public static final class UpdateResult {
        public boolean success;
        public boolean updated;
        public boolean challengeRequired;
        public String message = "";
        public String version = "";
    }

    public static UpdateResult installCached(Context context) {
        File cache = new File(context.getFilesDir(), CACHE_FILE);
        if (!cache.isFile()) return current("未找到远程功能配置缓存");
        try {
            String envelope = readText(new FileInputStream(cache), MAX_BUNDLE_BYTES);
            UpdateResult result = installEnvelope(envelope);
            if (result.success) result.message = "已加载远程功能配置";
            return result;
        } catch (Exception e) {
            return current("远程功能配置读取失败：" + safeMessage(e));
        }
    }

    public static UpdateResult fetchAndInstall(Context context) {
        HttpURLConnection connection = null;
        try {
            String currentVersion = URLEncoder.encode(configVersion, "UTF-8");
            connection = (HttpURLConnection) new URL(
                ENDPOINT + "?current=" + currentVersion
            ).openConnection();
            connection.setConnectTimeout(7000);
            connection.setReadTimeout(15000);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty(
                "X-API-Key",
                CloudApiCredentials.MOBILE_API_KEY
            );
            connection.setRequestProperty("User-Agent", CloudflareSession.USER_AGENT);
            connection.setRequestProperty("Connection", "close");
            CloudflareSession.applyCookies(connection, ENDPOINT);
            HandshakeClient.apply(connection);

            int status = connection.getResponseCode();
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putLong(PREF_LAST_CHECK, System.currentTimeMillis())
                .apply();
            if (status == HttpURLConnection.HTTP_NOT_MODIFIED) {
                UpdateResult result = current("远程功能配置已是最新");
                result.success = true;
                return result;
            }
            if (status != HttpURLConnection.HTTP_OK) {
                UpdateResult result = current("功能配置服务器返回 HTTP " + status);
                result.success = false;
                if (status == HttpURLConnection.HTTP_UNAUTHORIZED) {
                    HandshakeClient.clear();
                }
                if (status == HttpURLConnection.HTTP_FORBIDDEN) {
                    result.challengeRequired = true;
                    CloudflareSession.markChallenge(ENDPOINT);
                }
                return result;
            }
            String envelope = readText(connection.getInputStream(), MAX_BUNDLE_BYTES);
            UpdateResult result = installEnvelope(envelope);
            if (result.success) {
                try {
                    writeCache(context, envelope);
                } catch (Exception cacheError) {
                    result.message += "；缓存保存失败：" + safeMessage(cacheError);
                }
            }
            return result;
        } catch (Exception e) {
            UpdateResult result = current("远程功能配置更新失败：" + safeMessage(e));
            result.success = false;
            return result;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    public static boolean shouldCheck(Context context) {
        long last = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getLong(PREF_LAST_CHECK, 0L);
        return System.currentTimeMillis() - last >= CHECK_INTERVAL_MS;
    }

    public static boolean isFeatureEnabled(String key) {
        return features.optBoolean(key, false);
    }

    public static String getConfigVersion() {
        return configVersion;
    }

    public static String displayVersion(Context context) {
        String base = context.getString(R.string.app_version_base);
        if (!isFeatureEnabled("version_badge_override")) return "v" + base;

        String direct = features.optString("version_badge_text", "").trim();
        if (!direct.isEmpty()) return direct;

        String prefix = features.optString("version_badge_prefix", "v");
        String format = features.optString(
            "version_badge_format",
            "{major}.{minor}.{patch}"
        );
        String[] parts = base.split("\\.");
        String major = parts.length > 0 ? parts[0] : "0";
        String minor = parts.length > 1 ? parts[1] : "0";
        String patch = parts.length > 2 ? parts[2] : "0";
        return prefix + format
            .replace("{major}", major)
            .replace("{minor}", minor)
            .replace("{patch}", patch);
    }

    private static UpdateResult installEnvelope(String envelopeText) {
        try {
            JSONObject envelope = new JSONObject(envelopeText);
            String version = envelope.optString("version", "");
            byte[] payload;
            try {
                payload = BundleSignatureVerifier.verifyEnvelope(
                    envelope,
                    "config"
                );
            } catch (Exception signatureError) {
                return failed(
                    "功能配置签名校验失败："
                        + safeMessage(signatureError)
                );
            }
            if (payload.length == 0 || payload.length > MAX_BUNDLE_BYTES) {
                return failed("功能配置内容无效");
            }

            JSONObject payloadJson = new JSONObject(new String(payload, StandardCharsets.UTF_8));
            String payloadVersion = payloadJson.optString("version", "");
            JSONObject nextFeatures = payloadJson.optJSONObject("features");
            if (!version.equals(payloadVersion) || nextFeatures == null) {
                return failed("功能配置版本或内容无效");
            }
            if (!configVersion.isEmpty()
                && compareVersions(version, configVersion) < 0) {
                return failed("功能配置低于当前版本，已拒绝降级");
            }

            boolean updated = compareVersions(version, configVersion) > 0;
            features = nextFeatures;
            configVersion = version;
            UpdateResult result = current("远程功能配置已应用");
            result.success = true;
            result.updated = updated;
            return result;
        } catch (Exception e) {
            return failed("功能配置解析失败：" + safeMessage(e));
        }
    }

    private static UpdateResult current(String message) {
        UpdateResult result = new UpdateResult();
        result.message = message;
        result.version = configVersion;
        return result;
    }

    private static UpdateResult failed(String message) {
        UpdateResult result = current(message);
        result.success = false;
        return result;
    }

    private static int compareVersions(String left, String right) {
        String[] a = left.split("[^0-9A-Za-z]+");
        String[] b = right.split("[^0-9A-Za-z]+");
        int length = Math.max(a.length, b.length);
        for (int i = 0; i < length; i++) {
            String x = i < a.length ? a[i] : "0";
            String y = i < b.length ? b[i] : "0";
            int comparison;
            try {
                comparison = Long.compare(Long.parseLong(x), Long.parseLong(y));
            } catch (NumberFormatException e) {
                comparison = x.compareTo(y);
            }
            if (comparison != 0) return comparison;
        }
        return 0;
    }

    private static String readText(InputStream stream, int limit) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        int total = 0;
        while ((read = stream.read(buffer)) != -1) {
            total += read;
            if (total > limit) throw new IllegalArgumentException("功能配置超过大小限制");
            out.write(buffer, 0, read);
        }
        stream.close();
        return out.toString("UTF-8");
    }

    private static void writeCache(Context context, String text) throws Exception {
        File target = new File(context.getFilesDir(), CACHE_FILE);
        File temp = new File(context.getFilesDir(), CACHE_FILE + ".tmp");
        FileOutputStream output = new FileOutputStream(temp);
        output.write(text.getBytes(StandardCharsets.UTF_8));
        output.flush();
        output.getFD().sync();
        output.close();
        if (!temp.renameTo(target)) {
            if (!target.exists() || !target.delete() || !temp.renameTo(target)) {
                throw new IllegalStateException("无法保存功能配置缓存");
            }
        }
    }

    private static String safeMessage(Exception e) {
        String value = e.getMessage();
        return value == null || value.isEmpty() ? e.getClass().getSimpleName() : value;
    }
}

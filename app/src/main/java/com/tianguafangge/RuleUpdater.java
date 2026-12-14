/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;

import org.json.JSONArray;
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
 * Downloads, verifies, caches and installs the local detection rule bundle.
 */
public final class RuleUpdater {

    private static final String ENDPOINT =
        CloudflareSession.BASE_URL + "/app-rules";
    private static final String CACHE_FILE = "scriptguard_rules_bundle.json";
    private static final String PREFS = "scriptguard_rules";
    private static final String PREF_LAST_UPDATE = "last_update";
    private static final int MAX_BUNDLE_BYTES = 2 * 1024 * 1024;

    private RuleUpdater() {}

    public static final class UpdateResult {
        public boolean success;
        public boolean updated;
        public boolean challengeRequired;
        public String message = "";
        public String version = "";
        public int count;

        public String statusText() {
            return "本地特征库：" + version + "\n规则数量：" + count
                + "\n黑名单数量：" + VirusRules.getBlacklistCount()
                + (VirusRules.isRemoteRules() ? "（联网规则）" : "（内置规则）");
        }
    }

    public static UpdateResult installCached(Context context) {
        File cache = new File(context.getFilesDir(), CACHE_FILE);
        if (!cache.isFile()) return current("未找到联网规则缓存");
        try {
            String envelope = readText(new FileInputStream(cache), MAX_BUNDLE_BYTES);
            UpdateResult result = installEnvelope(envelope);
            if (result.success) result.message = "已加载联网规则缓存";
            return result;
        } catch (Exception e) {
            return current("规则缓存读取失败：" + safeMessage(e));
        }
    }

    public static UpdateResult fetchAndInstall(Context context) {
        HttpURLConnection connection = null;
        try {
            String currentVersion = URLEncoder.encode(
                VirusRules.getRuleVersion(),
                "UTF-8"
            );
            connection = (HttpURLConnection) new URL(
                ENDPOINT + "?current=" + currentVersion
            ).openConnection();
            connection.setConnectTimeout(7000);
            connection.setReadTimeout(20000);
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
            if (status == HttpURLConnection.HTTP_NOT_MODIFIED) {
                UpdateResult result = current("特征库已是最新版本");
                result.success = true;
                return result;
            }
            if (status != HttpURLConnection.HTTP_OK) {
                UpdateResult result = current("更新服务器返回 HTTP " + status);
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
                    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .edit()
                        .putLong(PREF_LAST_UPDATE, System.currentTimeMillis())
                        .apply();
                } catch (Exception cacheError) {
                    result.message += "；缓存保存失败：" + safeMessage(cacheError);
                }
            }
            return result;
        } catch (Exception e) {
            UpdateResult result = current("联网更新失败：" + safeMessage(e));
            result.success = false;
            return result;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    public static long lastUpdateTime(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getLong(PREF_LAST_UPDATE, 0L);
    }

    private static UpdateResult installEnvelope(String envelopeText) {
        try {
            JSONObject envelope = new JSONObject(envelopeText);
            String version = envelope.optString("version", "");
            int expectedCount = envelope.optInt("count", 0);
            int expectedBlacklistCount = envelope.optInt("blacklist_count", 0);
            byte[] payload;
            try {
                payload = BundleSignatureVerifier.verifyEnvelope(
                    envelope,
                    "rules"
                );
            } catch (Exception signatureError) {
                return failed(
                    "规则包签名校验失败："
                        + safeMessage(signatureError)
                );
            }
            if (payload.length == 0 || payload.length > MAX_BUNDLE_BYTES) {
                return failed("规则包内容无效");
            }

            JSONObject payloadJson = new JSONObject(new String(payload, StandardCharsets.UTF_8));
            String payloadVersion = payloadJson.optString("version", "");
            JSONArray rules = payloadJson.optJSONArray("rules");
            JSONArray hashes = payloadJson.optJSONArray("hashes");
            if (!version.equals(payloadVersion) || rules == null
                || rules.length() != expectedCount
                || hashes == null
                || hashes.length() != expectedBlacklistCount) {
                return failed("规则包版本或数量不一致");
            }
            if (compareVersions(version, VirusRules.getRuleVersion()) < 0) {
                return failed("规则包版本低于当前版本，已拒绝降级");
            }
            String previousVersion = VirusRules.getRuleVersion();
            if (!VirusRules.installRemoteRules(version, rules, hashes)) {
                return failed("规则文件存在不兼容的正则表达式");
            }

            UpdateResult result = current("特征库更新成功");
            result.success = true;
            result.updated = compareVersions(version, previousVersion) > 0;
            return result;
        } catch (Exception e) {
            return failed("规则包解析失败：" + safeMessage(e));
        }
    }

    private static UpdateResult current(String message) {
        UpdateResult result = new UpdateResult();
        result.message = message;
        result.version = VirusRules.getRuleVersion();
        result.count = VirusRules.getRuleCount();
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
        byte[] buffer = new byte[8192];
        int read;
        int total = 0;
        while ((read = stream.read(buffer)) != -1) {
            total += read;
            if (total > limit) throw new IllegalArgumentException("规则包超过大小限制");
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
                throw new IllegalStateException("无法保存规则缓存");
            }
        }
    }

    private static String safeMessage(Exception e) {
        String value = e.getMessage();
        return value == null || value.isEmpty() ? e.getClass().getSimpleName() : value;
    }
}

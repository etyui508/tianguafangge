/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Reads the independent server-managed online scan version.
 */
public final class ScanVersionClient {

    private static final String ENDPOINT =
        CloudflareSession.BASE_URL + "/versions";
    private static final String PREFS = "scriptguard_versions";
    private static final String PREF_ONLINE_VERSION = "online_scan_version";
    private static final String PREF_ONLINE_NAME = "online_scan_name";
    private static final int MAX_RESPONSE_BYTES = 128 * 1024;

    private ScanVersionClient() {}

    public static final class VersionInfo {
        public boolean success;
        public boolean challengeRequired;
        public String onlineVersion = "";
        public String onlineName = "";
        public String message = "";
    }

    public static VersionInfo loadCached(Context context) {
        VersionInfo info = new VersionInfo();
        info.onlineVersion = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(PREF_ONLINE_VERSION, "");
        info.onlineName = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(PREF_ONLINE_NAME, "");
        info.success = !info.onlineVersion.isEmpty();
        info.message = info.success ? "已加载在线查杀版本缓存" : "未获取在线查杀版本";
        return info;
    }

    public static VersionInfo refresh(Context context) {
        VersionInfo info = new VersionInfo();
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(ENDPOINT).openConnection();
            connection.setConnectTimeout(6000);
            connection.setReadTimeout(12000);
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
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                if (connection.getResponseCode() == HttpURLConnection.HTTP_UNAUTHORIZED) {
                    HandshakeClient.clear();
                }
                if (connection.getResponseCode() == HttpURLConnection.HTTP_FORBIDDEN) {
                    info.challengeRequired = true;
                    CloudflareSession.markChallenge(ENDPOINT);
                }
                info.message = "版本服务器返回 HTTP " + connection.getResponseCode();
                return info;
            }
            String body = readText(connection.getInputStream());
            JSONObject root = new JSONObject(body);
            JSONObject online = root.optJSONObject("online_scan");
            if (online == null) {
                info.message = "在线查杀版本格式无效";
                return info;
            }
            String version = online.optString("version", "").trim();
            if (!version.matches("[0-9A-Za-z._-]{1,64}")) {
                info.message = "在线查杀版本号格式无效";
                return info;
            }
            info.onlineVersion = version;
            info.onlineName = online.optString("name", "ScriptGuard Online Scanner");
            info.success = true;
            info.message = "在线查杀版本已更新";
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_ONLINE_VERSION, info.onlineVersion)
                .putString(PREF_ONLINE_NAME, info.onlineName)
                .apply();
            return info;
        } catch (Exception e) {
            info.message = "在线查杀版本获取失败："
                + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            return info;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    public static String displayVersion(Context context) {
        String version = loadCached(context).onlineVersion;
        return version.isEmpty() ? "未获取" : version;
    }

    private static String readText(InputStream stream) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        int total = 0;
        while ((read = stream.read(buffer)) != -1) {
            total += read;
            if (total > MAX_RESPONSE_BYTES) {
                throw new IllegalArgumentException("版本响应超过大小限制");
            }
            out.write(buffer, 0, read);
        }
        stream.close();
        return out.toString("UTF-8");
    }
}

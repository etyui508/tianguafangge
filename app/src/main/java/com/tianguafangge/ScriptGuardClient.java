/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Client for the ScriptGuard cloud scanner.
 *
 * The API is always called in English mode so the response contract is stable
 * on Android devices regardless of the system locale.
 */
public final class ScriptGuardClient {

    public static final int MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
    private static final String ENDPOINT =
        CloudflareSession.BASE_URL + "/scan?lang=en";
    private static final int CONNECT_TIMEOUT_MS = 8000;
    private static final int READ_TIMEOUT_MS = 25000;
    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;

    private ScriptGuardClient() {}

    public static final class ScanResult {
        public boolean online;
        public boolean dangerous;
        public boolean challengeRequired;
        public String riskLevel = "";
        public int riskScore;
        public String error = "";
        public final List<String> tags = new ArrayList<String>();
        public final List<String> ruleDetails = new ArrayList<String>();

        public String detailText() {
            StringBuilder sb = new StringBuilder();
            if (online) {
                sb.append("云端结果：")
                    .append(dangerous ? "发现危险脚本" : "安全")
                    .append("（").append(riskLevel).append("，")
                    .append(riskScore).append(" 分）\n");
                if (dangerous && !tags.isEmpty()) {
                    sb.append("危险标签：").append(join(tags)).append("\n");
                }
                if (dangerous && !ruleDetails.isEmpty()) {
                    sb.append("命中规则：\n");
                    for (String rule : ruleDetails) {
                        sb.append("· ").append(rule).append("\n");
                    }
                }
            } else {
                sb.append("云端扫描不可用，已回退到本地规则。\n");
                if (error != null && !error.isEmpty()) {
                    sb.append("原因：").append(error).append("\n");
                }
            }
            return sb.toString();
        }
    }

    public static ScanResult scan(byte[] content, String filename) {
        return scan(content, filename, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
    }

    /**
     * Runtime interception has a shorter deadline because the script process
     * remains frozen while the cloud verdict is requested.
     */
    public static ScanResult scanForRuntime(byte[] content, String filename) {
        return scan(content, filename, 4000, 10000);
    }

    private static ScanResult scan(
        byte[] content,
        String filename,
        int connectTimeoutMs,
        int readTimeoutMs
    ) {
        ScanResult result = new ScanResult();
        if (content == null || content.length == 0) {
            result.error = "empty file";
            return result;
        }
        if (content.length > MAX_UPLOAD_BYTES) {
            result.error = "file exceeds 20 MiB";
            return result;
        }

        HttpURLConnection connection = null;
        try {
            String boundary = "----ScriptGuard" + UUID.randomUUID().toString().replace("-", "");
            byte[] body = buildMultipartBody(content, safeFilename(filename), boundary);
            connection = (HttpURLConnection) new URL(ENDPOINT).openConnection();
            connection.setConnectTimeout(connectTimeoutMs);
            connection.setReadTimeout(readTimeoutMs);
            connection.setRequestMethod("POST");
            connection.setDoInput(true);
            connection.setDoOutput(true);
            connection.setUseCaches(false);
            connection.setFixedLengthStreamingMode(body.length);
            connection.setRequestProperty("Content-Type",
                "multipart/form-data; boundary=" + boundary);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Accept-Language", "en");
            connection.setRequestProperty(
                "X-API-Key",
                CloudApiCredentials.MOBILE_API_KEY
            );
            connection.setRequestProperty("User-Agent", CloudflareSession.USER_AGENT);
            connection.setRequestProperty("Connection", "close");
            CloudflareSession.applyCookies(connection, ENDPOINT);
            HandshakeClient.apply(connection);

            OutputStream output = connection.getOutputStream();
            output.write(body);
            output.flush();
            output.close();

            int status = connection.getResponseCode();
            InputStream responseStream = status >= 200 && status < 300
                ? connection.getInputStream()
                : connection.getErrorStream();
            String responseText = readLimited(responseStream, MAX_RESPONSE_BYTES);
            if (status != 200) {
                if (status == HttpURLConnection.HTTP_FORBIDDEN) {
                    result.challengeRequired = true;
                    CloudflareSession.markChallenge(ENDPOINT);
                }
                if (status == HttpURLConnection.HTTP_UNAUTHORIZED) {
                    HandshakeClient.clear();
                }
                result.error = "HTTP " + status;
                return result;
            }

            JSONObject root = new JSONObject(responseText);
            result.online = root.optBoolean("ok", false);
            result.dangerous = root.optBoolean("dangerous_script", false);
            result.riskLevel = root.optString("risk_level", result.dangerous ? "unknown" : "safe");
            result.riskScore = root.optInt("risk_score", 0);
            readStringArray(root.optJSONArray("dangerous_tags"), result.tags);
            readMatchedRules(root.optJSONArray("matched_rules"), result.ruleDetails);
            if (result.dangerous && result.tags.isEmpty()) {
                result.tags.add("dangerous_script");
            }
            if (!result.online) {
                result.error = "invalid API response";
            }
            return result;
        } catch (Exception e) {
            result.online = false;
            result.dangerous = false;
            String message = e.getMessage();
            result.error = message == null || message.isEmpty()
                ? e.getClass().getSimpleName()
                : message;
            return result;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static byte[] buildMultipartBody(byte[] content, String filename, String boundary)
        throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream(content.length + 4096);
        writeUtf8(out, "--" + boundary + "\r\n");
        writeUtf8(out, "Content-Disposition: form-data; name=\"file\"; filename=\""
            + filename + "\"\r\n");
        writeUtf8(out, "Content-Type: application/octet-stream\r\n\r\n");
        out.write(content);
        writeUtf8(out, "\r\n--" + boundary + "--\r\n");
        return out.toByteArray();
    }

    private static void writeUtf8(ByteArrayOutputStream out, String value) throws Exception {
        out.write(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String safeFilename(String value) {
        if (value == null || value.trim().isEmpty()) return "uploaded-script";
        String safe = value.replace("\\", "_").replace("/", "_")
            .replace("\"", "_").replace("\r", "_").replace("\n", "_");
        return safe.length() > 180 ? safe.substring(0, 180) : safe;
    }

    private static String readLimited(InputStream stream, int maxBytes) throws Exception {
        if (stream == null) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        int total = 0;
        while ((read = stream.read(buffer)) != -1) {
            if (total + read > maxBytes) {
                out.write(buffer, 0, maxBytes - total);
                break;
            }
            out.write(buffer, 0, read);
            total += read;
        }
        stream.close();
        return out.toString("UTF-8");
    }

    private static void readStringArray(JSONArray array, List<String> target) {
        if (array == null) return;
        for (int i = 0; i < array.length() && target.size() < 12; i++) {
            String value = array.optString(i, "").trim();
            if (!value.isEmpty() && !"safe".equalsIgnoreCase(value)) target.add(value);
        }
    }

    private static void readMatchedRules(JSONArray array, List<String> target) {
        if (array == null) return;
        for (int i = 0; i < array.length() && target.size() < 8; i++) {
            JSONObject hit = array.optJSONObject(i);
            if (hit == null) continue;
            String name = hit.optString("rule_name", hit.optString("rule_id", "rule"));
            int line = hit.optInt("line", 0);
            String severity = hit.optString("severity", "unknown");
            target.add(name + (line > 0 ? "（第 " + line + " 行）" : "")
                + " [" + severity + "]");
        }
    }

    private static String join(List<String> values) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(values.get(i));
        }
        return sb.toString();
    }
}

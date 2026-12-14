/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Fetches the short-lived rotating application/server handshake token.
 * The token is never compiled into the APK.
 */
public final class HandshakeClient {

    private static final String ENDPOINT =
        CloudflareSession.BASE_URL + "/handshake";
    private static final Object LOCK = new Object();
    private static String token = "";
    private static long expiresAt;

    private HandshakeClient() {}

    public static void apply(HttpURLConnection connection) {
        if (connection == null) return;
        String current = currentToken();
        if (!current.isEmpty()) {
            connection.setRequestProperty("X-SG-Handshake", current);
        }
    }

    public static String currentToken() {
        synchronized (LOCK) {
            long now = System.currentTimeMillis() / 1000L;
            if (!token.isEmpty() && expiresAt > now + 5) {
                return token;
            }
            token = "";
            fetchLocked();
            return token;
        }
    }

    public static void clear() {
        synchronized (LOCK) {
            token = "";
            expiresAt = 0;
        }
    }

    private static void fetchLocked() {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(ENDPOINT).openConnection();
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(8000);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("X-API-Key", CloudflareSession.MOBILE_API_KEY);
            connection.setRequestProperty("User-Agent", CloudflareSession.USER_AGENT);
            connection.setRequestProperty("Connection", "close");
            CloudflareSession.applyCookies(connection, ENDPOINT);
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                return;
            }
            String body = readBody(connection.getInputStream());
            JSONObject root = new JSONObject(body);
            String next = root.optString("token", "").trim();
            long nextExpiry = root.optLong("expires_at", 0L);
            if (!next.isEmpty() && nextExpiry > System.currentTimeMillis() / 1000L + 5) {
                token = next;
                expiresAt = nextExpiry;
            }
        } catch (Exception ignored) {
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static String readBody(InputStream stream) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        int total = 0;
        while ((read = stream.read(buffer)) != -1) {
            total += read;
            if (total > 64 * 1024) throw new IllegalArgumentException("handshake response too large");
            output.write(buffer, 0, read);
        }
        stream.close();
        return output.toString(StandardCharsets.UTF_8.name());
    }
}

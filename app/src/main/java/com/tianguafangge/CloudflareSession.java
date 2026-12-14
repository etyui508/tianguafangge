/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.webkit.CookieManager;

import java.net.HttpURLConnection;

/**
 * Shares Cloudflare verification cookies between the WebView challenge page
 * and native HttpURLConnection API calls.
 */
public final class CloudflareSession {

    public static final String API_ORIGIN =
        "https://api.bony-doorframe-shortly.top";
    public static final String BASE_URL =
        API_ORIGIN + "/v1/scriptguard";
    public static final String CHALLENGE_URL = BASE_URL + "/human-check";
    public static final String MOBILE_API_KEY =
        CloudApiCredentials.MOBILE_API_KEY;
    public static final String USER_AGENT = "TianguaFangge-Android/2.5.1";

    private static final Object LOCK = new Object();
    private static String pendingEndpoint = "";

    private CloudflareSession() {}

    public static void markChallenge(String endpoint) {
        synchronized (LOCK) {
            pendingEndpoint = endpoint == null ? "" : endpoint;
        }
    }

    public static boolean hasPendingChallenge() {
        synchronized (LOCK) {
            return !pendingEndpoint.isEmpty();
        }
    }

    public static String consumeChallenge() {
        synchronized (LOCK) {
            String endpoint = pendingEndpoint;
            pendingEndpoint = "";
            return endpoint;
        }
    }

    public static boolean hasClearance() {
        try {
            String cookie = CookieManager.getInstance().getCookie(BASE_URL);
            return cookie != null && cookie.contains("cf_clearance=");
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static void clearChallenge() {
        synchronized (LOCK) {
            pendingEndpoint = "";
        }
    }

    public static void applyCookies(HttpURLConnection connection, String endpoint) {
        if (connection == null) return;
        try {
            String cookie = CookieManager.getInstance().getCookie(endpoint);
            if (cookie != null && !cookie.trim().isEmpty()) {
                connection.setRequestProperty("Cookie", cookie);
            }
        } catch (Throwable ignored) {
        }
    }

    public static String cookieHeader(String endpoint) {
        try {
            String cookie = CookieManager.getInstance().getCookie(endpoint);
            return cookie == null ? "" : cookie;
        } catch (Throwable ignored) {
            return "";
        }
    }
}

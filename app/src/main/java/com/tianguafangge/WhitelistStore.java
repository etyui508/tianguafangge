/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Device-local script whitelist.
 *
 * Hash entries are content-bound. Path entries are normalized and can cover
 * either one exact path or a directory subtree.
 */
public final class WhitelistStore {

    private static final String PREFS = "local_script_whitelist";
    private static final String KEY_ENTRIES = "entries";

    public static final String KIND_HASH = "hash";
    public static final String KIND_PATH = "path";

    private WhitelistStore() {}

    public static final class Entry {
        public final String kind;
        public final String value;
        public final String label;
        public final boolean directory;
        public final long addedAt;

        Entry(
            String kind,
            String value,
            String label,
            boolean directory,
            long addedAt
        ) {
            this.kind = kind;
            this.value = value;
            this.label = label;
            this.directory = directory;
            this.addedAt = addedAt;
        }

        public String displayTitle() {
            if (KIND_HASH.equals(kind)) {
                return "脚本哈希：" + (label.isEmpty() ? "未命名脚本" : label);
            }
            return directory ? "目录白名单：" + value : "路径白名单：" + value;
        }

        public String displayValue() {
            if (KIND_HASH.equals(kind)) {
                return value + "\n文件内容变化后必须重新添加";
            }
            return directory ? "允许此目录及全部子路径" : "仅允许这个精确路径";
        }
    }

    public static synchronized List<Entry> entries(Context context) {
        List<Entry> result = new ArrayList<Entry>();
        SharedPreferences prefs = prefs(context);
        String raw = prefs.getString(KEY_ENTRIES, "[]");
        try {
            JSONArray array = new JSONArray(raw);
            for (int i = 0; i < array.length(); i++) {
                JSONObject item = array.optJSONObject(i);
                if (item == null) continue;
                String kind = item.optString("kind", "");
                String value = item.optString("value", "");
                if (!KIND_HASH.equals(kind) && !KIND_PATH.equals(kind)) continue;
                if (value.isEmpty()) continue;
                result.add(new Entry(
                    kind,
                    value,
                    item.optString("label", ""),
                    item.optBoolean("directory", false),
                    item.optLong("addedAt", 0L)
                ));
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    public static synchronized boolean addHash(
        Context context,
        String sha256,
        String label
    ) {
        String digest = sha256 == null ? "" : sha256.trim().toLowerCase();
        if (!digest.matches("[0-9a-f]{64}")) return false;
        return add(context, new Entry(
            KIND_HASH,
            digest,
            label == null ? "" : label.trim(),
            false,
            System.currentTimeMillis()
        ));
    }

    public static synchronized boolean addPath(
        Context context,
        String path,
        boolean directory
    ) {
        String normalized = normalizePath(path);
        if (!normalized.startsWith("/") || "/".equals(normalized)) return false;
        return add(context, new Entry(
            KIND_PATH,
            normalized,
            "",
            directory,
            System.currentTimeMillis()
        ));
    }

    public static synchronized boolean remove(Context context, Entry target) {
        if (target == null) return false;
        List<Entry> existing = entries(context);
        boolean removed = false;
        for (int i = existing.size() - 1; i >= 0; i--) {
            Entry item = existing.get(i);
            if (sameEntry(item, target)) {
                existing.remove(i);
                removed = true;
            }
        }
        if (removed) save(context, existing);
        return removed;
    }

    public static boolean isAllowed(Context context, String sha256, String path) {
        String digest = sha256 == null ? "" : sha256.trim().toLowerCase();
        String normalizedPath = normalizePath(path);
        for (Entry entry : entries(context)) {
            if (KIND_HASH.equals(entry.kind) && entry.value.equals(digest)) {
                return true;
            }
            if (KIND_PATH.equals(entry.kind) && normalizedPath.startsWith("/")) {
                if (entry.directory) {
                    if (normalizedPath.equals(entry.value)
                        || normalizedPath.startsWith(entry.value + "/")) {
                        return true;
                    }
                } else if (normalizedPath.equals(entry.value)) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean isHashAllowed(Context context, String sha256) {
        return isAllowed(context, sha256, "");
    }

    public static String normalizePath(String path) {
        if (path == null) return "";
        String value = path.trim().replace('\\', '/');
        if (value.isEmpty()) return "";
        boolean absolute = value.startsWith("/");
        String[] parts = value.split("/");
        List<String> output = new ArrayList<String>();
        for (String part : parts) {
            if (part.isEmpty() || ".".equals(part)) continue;
            if ("..".equals(part)) {
                if (!output.isEmpty()) output.remove(output.size() - 1);
            } else {
                output.add(part);
            }
        }
        String joined = join(output);
        return absolute ? "/" + joined : joined;
    }

    private static boolean add(Context context, Entry candidate) {
        List<Entry> existing = entries(context);
        for (Entry item : existing) {
            if (sameEntry(item, candidate)) return true;
        }
        existing.add(candidate);
        Collections.sort(existing, new java.util.Comparator<Entry>() {
            @Override
            public int compare(Entry left, Entry right) {
                return Long.compare(left.addedAt, right.addedAt);
            }
        });
        save(context, existing);
        return true;
    }

    private static boolean sameEntry(Entry left, Entry right) {
        return left.kind.equals(right.kind)
            && left.value.equals(right.value)
            && left.directory == right.directory;
    }

    private static void save(Context context, List<Entry> entries) {
        JSONArray array = new JSONArray();
        for (Entry entry : entries) {
            JSONObject item = new JSONObject();
            try {
                item.put("kind", entry.kind);
                item.put("value", entry.value);
                item.put("label", entry.label);
                item.put("directory", entry.directory);
                item.put("addedAt", entry.addedAt);
                array.put(item);
            } catch (Exception ignored) {
            }
        }
        prefs(context).edit().putString(KEY_ENTRIES, array.toString()).apply();
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext()
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static String join(List<String> parts) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append('/');
            sb.append(parts.get(i));
        }
        return sb.toString();
    }
}

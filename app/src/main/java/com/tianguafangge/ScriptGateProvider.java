/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;

/**
 * Receives script bytes from the LSPosed hook and blocks until this app
 * decides. The hook does not interpret the decision.
 */
public final class ScriptGateProvider extends ContentProvider {

    private static final String TAG = "TFJ-RuntimeGuard";

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        Bundle result = new Bundle();
        if (!"hold".equals(method) || !ScriptGate.isActive()) {
            result.putString("decision", "ALLOW");
            return result;
        }
        if (!callerIsMt()) {
            result.putString("decision", "DENY");
            return result;
        }
        int pid = Binder.getCallingPid();
        String kind = extras == null ? "inline" : extras.getString("kind", "inline");
        String subject = extras == null ? "-" : extras.getString("subject", "-");
        String command = extras == null ? "" : extras.getString("command", "");
        byte[] data = null;
        ParcelFileDescriptor body = null;
        if (extras != null) {
            body = extras.getParcelable("body");
        }
        if (body != null) {
            try {
                data = readFd(body);
            } catch (Exception error) {
                Log.e(TAG, "lsposed body read failed", error);
                data = null;
            } finally {
                try {
                    body.close();
                } catch (Exception ignored) {
                }
            }
        }
        String decision = RuntimeInterceptionManager.reviewSupplied(
            getContext(),
            pid,
            kind,
            subject,
            command,
            data
        );
        result.putString("decision", "ALLOW".equals(decision) ? "ALLOW" : "DENY");
        return result;
    }

    private boolean callerIsMt() {
        int uid = Binder.getCallingUid();
        String[] packages = getContext().getPackageManager().getPackagesForUid(uid);
        if (packages == null) return false;
        for (String name : packages) {
            if ("bin.mt.plus".equals(name)
                || "bin.mt.plus.canary".equals(name)
                || "bin.mt.termex".equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] readFd(ParcelFileDescriptor body) throws Exception {
        InputStream input = new FileInputStream(body.getFileDescriptor());
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int cap = ScriptGuardClient.MAX_UPLOAD_BYTES + 1;
        int total = 0;
        int read;
        while (total < cap
            && (read = input.read(buffer, 0, Math.min(buffer.length, cap - total))) != -1) {
            if (read == 0) break;
            output.write(buffer, 0, read);
            total += read;
        }
        return output.toByteArray();
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}

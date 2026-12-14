/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Minimal, fixed-path provider used only to hand the bundled Stellar APK to
 * Android's package installer through a temporary read grant.
 */
public final class BundledApkProvider extends ContentProvider {

    private static final String PATH = "stellar.apk";

    public static Uri uriFor(Context context) {
        return new Uri.Builder()
            .scheme("content")
            .authority(context.getPackageName() + ".stellar.install")
            .appendPath(PATH)
            .build();
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode)
        throws FileNotFoundException {
        if (!isBundledPath(uri) || !"r".equals(mode)) {
            throw new FileNotFoundException("Unsupported URI");
        }
        File file = StellarManagerHelper.bundledFile(getContext());
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Cursor query(
        Uri uri,
        String[] projection,
        String selection,
        String[] selectionArgs,
        String sortOrder
    ) {
        if (!isBundledPath(uri)) return null;
        File file = StellarManagerHelper.bundledFile(getContext());
        String[] columns = projection == null
            ? new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}
            : projection;
        MatrixCursor cursor = new MatrixCursor(columns, 1);
        Object[] row = new Object[columns.length];
        for (int i = 0; i < columns.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(columns[i])) {
                row[i] = StellarManagerHelper.ASSET_NAME;
            } else if (OpenableColumns.SIZE.equals(columns[i])) {
                row[i] = file.length();
            } else {
                row[i] = null;
            }
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        return isBundledPath(uri) ? "application/vnd.android.package-archive" : null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int update(
        Uri uri,
        ContentValues values,
        String selection,
        String[] selectionArgs
    ) {
        throw new UnsupportedOperationException();
    }

    private static boolean isBundledPath(Uri uri) {
        return uri != null
            && uri.getAuthority() != null
            && uri.getAuthority().endsWith(".stellar.install")
            && uri.getPathSegments().size() == 1
            && PATH.equals(uri.getPathSegments().get(0));
    }
}

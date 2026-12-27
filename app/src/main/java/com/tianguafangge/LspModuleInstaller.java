/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

/**
 * 把本应用登记进正在运行的 LSPosed / Vector 模块库，并勾上 MT。
 * 不刷 Vector，不重启。库结构以当场读到的表为准。
 */
public final class LspModuleInstaller {
    private static final String DB = "/data/adb/lspd/config/modules_config.db";
    private static final String[] SCOPES = {
        "bin.mt.plus",
        "bin.mt.plus.canary",
        "bin.mt.termex"
    };

    private LspModuleInstaller() {}

    public static final class Outcome {
        public final boolean success;
        public final String message;

        Outcome(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }

    public static Outcome install(Context context) {
        if (context == null) {
            return new Outcome(false, "没有应用上下文，没有写入。");
        }
        String pkg = context.getPackageName();
        String apk = context.getPackageCodePath();
        if (!safeName(pkg) || apk == null || apk.indexOf('\'') >= 0) {
            return new Outcome(false, "包名或安装路径不能写入模块库。");
        }
        StringBuilder cmd = new StringBuilder();
        cmd.append(": tianguafangge-internal; /system/bin/app_process ");
        cmd.append("-Djava.class.path=").append(quote(apk)).append(' ');
        cmd.append("-Xnoimage-dex2oat /system/bin --nice-name=tgfg-lsp ");
        cmd.append("com.tianguafangge.LspModuleInstaller ");
        cmd.append(quote(DB)).append(' ');
        cmd.append(quote(pkg)).append(' ');
        cmd.append(quote(apk));
        for (int i = 0; i < SCOPES.length; i++) {
            cmd.append(' ').append(quote(SCOPES[i]));
        }
        String output = RootShell.execRoot(cmd.toString(), 30000L);
        if (output != null && output.contains("TGFG_LSP_OK")) {
            return new Outcome(true,
                "甜瓜防格已写进模块库，作用域勾了 MT 管理器。重启后才会注入到 MT。这次没有重启。防护开关要开着。");
        }
        return new Outcome(false, "甜瓜模块没写进去。\n" + tail(output));
    }

    /**
     * 由 root 下的 app_process 调用。直接打开框架正在用的库。
     */
    public static void main(String[] args) {
        if (args == null || args.length < 4) {
            System.out.println("TGFG_LSP_FAIL 参数不够");
            return;
        }
        SQLiteDatabase db = null;
        try {
            String path = args[0];
            String pkg = args[1];
            String apk = args[2];
            db = SQLiteDatabase.openDatabase(
                path, null, SQLiteDatabase.OPEN_READWRITE);
            boolean stateTable = tableExists(db, "modules_state");
            boolean enabledColumn = columnExists(db, "modules", "enabled");
            boolean scopeMid = columnExists(db, "scope", "mid");
            db.beginTransaction();
            try {
                if (stateTable && !scopeMid) {
                    writeLsposed(db, pkg, apk, args);
                } else if (enabledColumn && scopeMid) {
                    writeVector(db, pkg, apk, args);
                } else {
                    throw new IllegalStateException("模块库结构认不出来");
                }
                db.setTransactionSuccessful();
            } finally {
                db.endTransaction();
            }
            System.out.println("TGFG_LSP_OK");
        } catch (Throwable error) {
            String detail = error.getMessage();
            if (detail == null) detail = error.getClass().getSimpleName();
            System.out.println("TGFG_LSP_FAIL " + detail);
        } finally {
            if (db != null) db.close();
        }
    }

    private static void writeLsposed(SQLiteDatabase db, String pkg, String apk, String[] args) {
        exec(db, "modules",
            "INSERT OR IGNORE INTO modules(module_pkg_name, apk_path) VALUES(?, ?)",
            new Object[]{pkg, apk});
        exec(db, "apk",
            "UPDATE modules SET apk_path=? WHERE module_pkg_name=?",
            new Object[]{apk, pkg});
        exec(db, "state",
            "INSERT OR IGNORE INTO modules_state(module_pkg_name, user_id, enabled, scope_request_blocked) VALUES(?, 0, 1, 0)",
            new Object[]{pkg});
        exec(db, "enable",
            "UPDATE modules_state SET enabled=1, scope_request_blocked=0 WHERE module_pkg_name=? AND user_id=0",
            new Object[]{pkg});
        for (int i = 3; i < args.length; i++) {
            exec(db, "scope",
                "INSERT OR IGNORE INTO scope(module_pkg_name, app_pkg_name, user_id) VALUES(?, ?, 0)",
                new Object[]{pkg, args[i]});
        }
    }

    private static void exec(SQLiteDatabase db, String step, String sql, Object[] args) {
        try {
            db.execSQL(sql, args);
        } catch (RuntimeException error) {
            throw new IllegalStateException(step + ": " + error.getMessage(), error);
        }
    }

    private static void writeVector(SQLiteDatabase db, String pkg, String apk, String[] args) {
        db.execSQL(
            "INSERT OR IGNORE INTO modules(module_pkg_name, apk_path, enabled) VALUES(?, ?, 1)",
            new Object[]{pkg, apk});
        db.execSQL(
            "UPDATE modules SET apk_path=?, enabled=1 WHERE module_pkg_name=?",
            new Object[]{apk, pkg});
        long mid = -1L;
        Cursor cursor = db.rawQuery(
            "SELECT mid FROM modules WHERE module_pkg_name=?",
            new String[]{pkg});
        try {
            if (cursor.moveToFirst()) mid = cursor.getLong(0);
        } finally {
            cursor.close();
        }
        if (mid < 0L) throw new IllegalStateException("没有拿到模块编号");
        for (int i = 3; i < args.length; i++) {
            db.execSQL(
                "INSERT OR IGNORE INTO scope(mid, app_pkg_name, user_id) VALUES(?, ?, 0)",
                new Object[]{Long.valueOf(mid), args[i]});
        }
    }

    private static boolean tableExists(SQLiteDatabase db, String name) {
        Cursor cursor = db.rawQuery(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            new String[]{name});
        try {
            return cursor.moveToFirst();
        } finally {
            cursor.close();
        }
    }

    private static boolean columnExists(SQLiteDatabase db, String table, String column) {
        Cursor cursor = db.rawQuery("PRAGMA table_info(" + table + ")", null);
        try {
            int nameIndex = cursor.getColumnIndex("name");
            if (nameIndex < 0) return false;
            while (cursor.moveToNext()) {
                if (column.equals(cursor.getString(nameIndex))) return true;
            }
            return false;
        } finally {
            cursor.close();
        }
    }

    private static boolean safeName(String value) {
        if (value == null || value.length() == 0) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '_' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    private static String quote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String tail(String output) {
        if (output == null || output.length() == 0) return "没有返回内容。";
        if (output.length() <= 1200) return output;
        return output.substring(output.length() - 1200);
    }
}

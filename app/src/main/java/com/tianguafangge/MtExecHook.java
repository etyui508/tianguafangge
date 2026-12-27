/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.Application;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Runs inside MT Manager. Reads the script that is about to start and hands
 * the bytes to 甜瓜防格. Allow or deny is the app's decision. This class
 * does not inspect the script.
 */
public final class MtExecHook implements IXposedHookLoadPackage {

    private static final String SHELL_LAUNCHER = "l.\u06db\u06df\u0736";
    private static final String SHELL_METHOD = "\u06df";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || !isMt(lpparam.packageName)) return;
        hookProcessBuilder();
        hook(lpparam.classLoader, "bin.mt.term.Exec", "createSubprocess",
            String.class, String.class, String[].class, String[].class, int[].class,
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String exe = param.args[0] instanceof String ? (String) param.args[0] : "";
                    StringBuilder text = new StringBuilder(exe);
                    if (param.args[2] instanceof String[]) {
                        for (String arg : (String[]) param.args[2]) {
                            if (arg == null) continue;
                            text.append(' ').append(arg);
                        }
                    }
                    String cwd = param.args[1] instanceof String ? (String) param.args[1] : null;
                    if (stop(text.toString(), cwd)) {
                        param.setThrowable(new java.io.IOException("甜瓜防格已拦截"));
                    }
                }
            });
        hook(lpparam.classLoader, "bin.mt.plus.Features3", "startMTIO",
            String.class, String.class,
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String first = param.args[0] instanceof String ? (String) param.args[0] : "";
                    String second = param.args[1] instanceof String ? (String) param.args[1] : "";
                    if (stop(first + " " + second, null)) {
                        param.setThrowable(new java.io.IOException("甜瓜防格已拦截"));
                    }
                }
            });
        hook(lpparam.classLoader, SHELL_LAUNCHER, SHELL_METHOD,
            String.class, boolean.class, boolean.class,
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String command = param.args[0] instanceof String ? (String) param.args[0] : "";
                    if (stop(command, null)) {
                        param.setThrowable(new java.io.IOException("甜瓜防格已拦截"));
                    }
                }
            });
    }

    private static void hookProcessBuilder() {
        try {
            Class<?> type = Class.forName("java.lang.ProcessBuilder", false, null);
            XposedHelpers.findAndHookMethod(
                type,
                "start",
                new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        List<String> args = commandOf(param.thisObject);
                        if (args == null) return;
                        String cwd = null;
                        try {
                            Object dir = param.thisObject.getClass()
                                .getMethod("directory").invoke(param.thisObject);
                            if (dir instanceof File) cwd = ((File) dir).getPath();
                        } catch (Throwable ignored) {
                        }
                        if (stop(join(args), cwd)) {
                            param.setThrowable(new java.io.IOException("甜瓜防格已拦截"));
                        }
                    }
                }
            );
        } catch (Throwable error) {
            XposedBridge.log(error);
        }
    }

    private static void hook(
        ClassLoader loader,
        String className,
        String method,
        Object... parameterTypesAndCallback
    ) {
        try {
            XposedHelpers.findAndHookMethod(className, loader, method, parameterTypesAndCallback);
        } catch (Throwable error) {
            XposedBridge.log("甜瓜防格未挂上 " + className + "." + method);
            XposedBridge.log(error);
        }
    }

    private static boolean isMt(String packageName) {
        return "bin.mt.plus".equals(packageName)
            || "bin.mt.plus.canary".equals(packageName)
            || "bin.mt.termex".equals(packageName);
    }

    /**
     * Ask 甜瓜. Returns true when the original call must not run.
     * A dead app fails open so MT is not stuck.
     */
    private static boolean stop(String command, String cwd) {
        if (command == null) return false;
        if (command.contains("tianguafangge-internal")
            || command.contains("/data/adb/tianguafangge/")
            || command.contains("/data/local/tmp/tianguafangge")
            || command.contains("/data/local/tmp/tgfg-")) {
            return false;
        }
        String subject = scriptPath(command, cwd);
        boolean inline = subject == null && inlineDanger(command);
        if (subject == null && !inline) return false;
        Application app = application();
        if (app == null) return false;
        ParcelFileDescriptor body = null;
        String kind = inline ? "inline" : "file";
        String wire = command.length() > 8000 ? command.substring(0, 8000) : command;
        try {
            if (subject != null) {
                body = openFile(new File(subject));
            }
            if (body == null && inline && command.length() > 8000) {
                body = spill(app, command);
            }
            Bundle extras = new Bundle();
            extras.putString("kind", kind);
            extras.putString("subject", subject == null ? "-" : subject);
            extras.putString("command", inline && body == null ? command : wire);
            if (body != null) extras.putParcelable("body", body);
            Bundle result = app.getContentResolver().call(
                Uri.parse("content://" + ScriptGate.AUTHORITY),
                "hold",
                null,
                extras
            );
            if (result == null) return false;
            return !"ALLOW".equals(result.getString("decision"));
        } catch (Throwable error) {
            XposedBridge.log(error);
            return false;
        } finally {
            if (body != null) {
                try {
                    body.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static ParcelFileDescriptor openFile(File file) {
        ParcelFileDescriptor opened = openOne(file);
        if (opened != null) return opened;
        String path = file.getPath();
        String alt = null;
        if (path.startsWith("/sdcard/")) {
            alt = "/storage/emulated/0/" + path.substring("/sdcard/".length());
        } else if (path.startsWith("/storage/emulated/0/")) {
            alt = "/sdcard/" + path.substring("/storage/emulated/0/".length());
        }
        if (alt == null) return null;
        return openOne(new File(alt));
    }

    private static ParcelFileDescriptor openOne(File file) {
        try {
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static ParcelFileDescriptor spill(Application app, String command) {
        FileOutputStream output = null;
        try {
            File file = File.createTempFile("tgfg-hook", ".sh", app.getCacheDir());
            output = new FileOutputStream(file);
            output.write(command.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            output.close();
            output = null;
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
        } catch (Exception ignored) {
            return null;
        } finally {
            if (output != null) {
                try {
                    output.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static String scriptPath(String text, String cwd) {
        String flat = text.replace('"', ' ').replace('\'', ' ');
        String[] words = flat.split("\\s+");
        for (String word : words) {
            if (word.startsWith("file://")) word = word.substring("file://".length());
            if (word.startsWith("/system/")
                || word.startsWith("/system_ext/")
                || word.startsWith("/vendor/")
                || word.startsWith("/product/")
                || word.startsWith("/apex/")
                || word.startsWith("/data/adb/")
                || word.startsWith("/sbin/")
                || word.startsWith("/bin/")
                || word.startsWith("/data/local/tmp/tianguafangge")
                || word.startsWith("/data/local/tmp/tgfg-")) {
                continue;
            }
            boolean ext = word.endsWith(".sh")
                || word.endsWith(".bash")
                || word.endsWith(".js")
                || word.endsWith(".py")
                || word.endsWith(".lua");
            if (ext) {
                if (word.startsWith("/")) return word;
                String located = locateRelative(word, cwd);
                return located != null ? located : word;
            }
            if (word.startsWith("/sdcard/")
                || word.startsWith("/storage/")
                || word.startsWith("/mnt/")
                || word.startsWith("/data/media/")
                || word.startsWith("/data/user/")
                || word.startsWith("/data/data/")
                || word.startsWith("/tmp/")) {
                File file = new File(word);
                if (file.isFile()) return word;
            }
        }
        return null;
    }

    private static String locateRelative(String word, String cwd) {
        if (cwd != null && cwd.startsWith("/")) {
            File nested = new File(cwd, word);
            if (nested.isFile()) return nested.getAbsolutePath();
        }
        String[] bases = new String[] {
            "/sdcard/Download",
            "/sdcard",
            "/storage/emulated/0/Download",
            "/storage/emulated/0"
        };
        for (int i = 0; i < bases.length; i++) {
            File nested = new File(bases[i], word);
            if (nested.isFile()) return nested.getAbsolutePath();
        }
        if (cwd != null && cwd.startsWith("/")) {
            return new File(cwd, word).getAbsolutePath();
        }
        return null;
    }

    private static boolean inlineDanger(String command) {
        if (command.indexOf('\n') >= 0) return true;
        return command.contains("rm -rf /")
            || command.contains("rm -fr /")
            || command.contains("rm -r /")
            || command.contains("dd if=")
            || command.contains("dd of=/dev/")
            || command.contains("blkdiscard")
            || command.contains("mkfs")
            || command.contains("chmod 777 /system")
            || command.contains("chmod 777 /data")
            || command.contains("setprop ro.secure");
    }

    private static List<String> commandOf(Object builder) {
        try {
            Object value = builder.getClass().getMethod("command").invoke(builder);
            if (!(value instanceof List)) return null;
            List<?> raw = (List<?>) value;
            List<String> out = new ArrayList<String>();
            for (Object part : raw) {
                if (part != null) out.add(String.valueOf(part));
            }
            return out;
        } catch (Throwable error) {
            return null;
        }
    }

    private static String join(List<String> args) {
        StringBuilder text = new StringBuilder();
        for (String arg : args) {
            if (text.length() > 0) text.append(' ');
            text.append(arg);
        }
        return text.toString();
    }

    private static Application application() {
        try {
            Class<?> thread = Class.forName("android.app.ActivityThread");
            Object app = thread.getMethod("currentApplication").invoke(null);
            if (app instanceof Application) return (Application) app;
        } catch (Throwable ignored) {
        }
        return null;
    }
}

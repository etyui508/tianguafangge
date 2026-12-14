/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * 悬浮窗版紧急救机控制台。
 *
 * 为什么不走 Activity：Android 10 起系统会拦截"后台应用启动 Activity"，
 * 即使授予了悬浮窗权限，在别的 App 界面上也常常只启动不显示。
 * 救机面板必须能在任何界面立刻出现，所以这里改用 SYSTEM_ALERT_WINDOW 悬浮窗直接挂 View，
 * 不依赖 Activity，也就不会被后台启动限制拦掉。
 *
 * 前提：已授予「显示在其他应用上层」权限（设置里可开，本应用的一键授权会引导）。
 */
public final class EmergencyOverlay {

    private static final String TAG = "TFJ";

    private static final int SCREEN_MENU = 0;
    private static final int SCREEN_APPS = 1;
    private static final int SCREEN_ACTIONS = 2;

    private static final Handler main = new Handler(Looper.getMainLooper());

    private static Context appCtx;
    private static WindowManager wm;
    private static View root;
    private static TextView titleView;
    private static TextView subtitleView;
    private static ListView listView;
    private static ArrayAdapter<String> adapter;
    private static final List<String> rows = new ArrayList<String>();

    private static List<AppScanner.AppInfo> apps = new ArrayList<AppScanner.AppInfo>();
    private static int screen = SCREEN_MENU;
    private static AppScanner.AppInfo currentApp;
    private static boolean loading = false;

    private EmergencyOverlay() {}

    public static boolean isShowing() {
        return root != null;
    }

    /** 在任意界面弹出控制台（自动切到主线程）。 */
    public static void show(final Context ctx) {
        if (ctx == null) return;
        final Context c = ctx.getApplicationContext();
        main.post(new Runnable() {
            @Override
            public void run() {
                doShow(c);
            }
        });
    }

    private static void doShow(Context c) {
        if (!canOverlay(c)) {
            Log.w(TAG, "overlay denied");
            Toast.makeText(c, "缺少悬浮窗权限，无法弹出控制台", Toast.LENGTH_LONG).show();
            return;
        }
        if (root != null) {
            // 已经在显示：仅刷新标题，不重复叠加
            refreshTitle();
            return;
        }

        appCtx = c;
        wm = (WindowManager) c.getSystemService(Context.WINDOW_SERVICE);

        float density = c.getResources().getDisplayMetrics().density;

        LinearLayout box = new LinearLayout(c);
        box.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(0xFFFFFFFF);
        bg.setCornerRadius(24 * density);
        bg.setStroke((int) (1 * density), EmergencyUi.STROKE);
        box.setBackground(bg);
        box.setPadding(0, 0, 0, (int) (12 * density));

        View header = EmergencyUi.header(c, R.drawable.ic_warning_w, true, "紧急救机控制台", "");
        titleView = (TextView) header.findViewWithTag("title");
        subtitleView = (TextView) header.findViewWithTag("subtitle");
        box.addView(header, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        listView = new ListView(c);
        adapter = new ArrayAdapter<String>(c, android.R.layout.simple_list_item_1, rows) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                return EmergencyUi.rowView(getContext(), convertView,
                        EmergencyUi.twoLine(getItem(position)),
                        iconFor(position), dangerFor(position));
            }
        };
        listView.setAdapter(adapter);
        listView.setDivider(new ColorDrawable(EmergencyUi.STROKE));
        listView.setDividerHeight(1);
        listView.setSelector(new ColorDrawable(0x1F0E9F6E));
        listView.setVerticalScrollBarEnabled(false);
        box.addView(listView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, (int) (300 * density)));

        TextView close = new TextView(c);
        close.setText("关闭控制台");
        close.setTextColor(EmergencyUi.INK2);
        close.setTextSize(15);
        close.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        close.setGravity(Gravity.CENTER);
        close.setBackground(EmergencyUi.round(c, EmergencyUi.SURFACE_ALT, 14));
        close.setPadding(0, (int) (13 * density), 0, (int) (13 * density));
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hide();
            }
        });
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        closeLp.setMargins((int) (14 * density), (int) (10 * density), (int) (14 * density), 0);
        box.addView(close, closeLp);

        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                handleClick(position);
            }
        });

        WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                (int) (330 * density),
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                android.graphics.PixelFormat.TRANSLUCENT);
        lp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
        lp.y = (int) (120 * density);

        root = box;
        try {
            wm.addView(root, lp);
            Log.i(TAG, "overlay: console shown");
        } catch (Throwable t) {
            root = null;
            Log.w(TAG, "overlay: addView failed: " + t);
            Toast.makeText(c, "悬浮窗被系统拒绝", Toast.LENGTH_LONG).show();
            return;
        }

        lastOpenAt = System.currentTimeMillis();
        setScreen(SCREEN_MENU);
        loadAppsIfNeeded();
    }

    private static long lastOpenAt = 0;

    public static void hide() {
        main.post(new Runnable() {
            @Override
            public void run() {
                doHide();
            }
        });
    }

    private static void doHide() {
        if (root != null && wm != null) {
            try {
                wm.removeView(root);
            } catch (Throwable ignored) {
            }
        }
        root = null;
        listView = null;
        adapter = null;
        titleView = null;
        subtitleView = null;
    }

    private static boolean canOverlay(Context c) {
        try {
            return Settings.canDrawOverlays(c);
        } catch (Throwable t) {
            return false;
        }
    }

    private static void refreshTitle() {
        if (titleView != null) {
            titleView.setText("紧急救机控制台");
        }
        if (subtitleView != null) {
            subtitleView.setText("通道：" + PrivilegedExecutor.currentMode());
        }
    }

    /** 仅外观：当前页第 position 行用哪个图标。 */
    private static int iconFor(int position) {
        int[] menu = {R.drawable.ic_scan_apps, R.drawable.ic_flash, R.drawable.ic_info};
        int[] actions = {R.drawable.ic_stop, R.drawable.ic_pause, R.drawable.ic_play,
                R.drawable.ic_sweep, R.drawable.ic_delete, R.drawable.ic_back};
        if (screen == SCREEN_MENU && position < menu.length) return menu[position];
        if (screen == SCREEN_ACTIONS && position < actions.length) return actions[position];
        return 0;
    }

    /** 仅外观：清除数据、卸载两行用红色强调。 */
    private static boolean dangerFor(int position) {
        return screen == SCREEN_ACTIONS && (position == 3 || position == 4);
    }

    private static void setRows(String[] items) {
        rows.clear();
        Collections.addAll(rows, items);
        if (adapter != null) adapter.notifyDataSetChanged();
    }

    private static void setScreen(int s) {
        screen = s;
        refreshTitle();
        if (s == SCREEN_MENU) {
            setRows(new String[]{
                    "① 选择应用处理（停止 / 冻结 / 解冻 / 清数据 / 卸载）",
                    "② 一键清理：停止所有后台应用",
                    "③ 查看提权通道说明"
            });
        } else if (s == SCREEN_APPS) {
            if (apps.isEmpty()) {
                setRows(new String[]{loading ? "正在读取应用列表…" : "（未发现第三方应用）"});
            } else {
                String[] items = new String[apps.size()];
                for (int i = 0; i < apps.size(); i++) {
                    AppScanner.AppInfo a = apps.get(i);
                    items[i] = a.label + (a.enabled ? "" : "（已停用）") + "\n" + a.packageName;
                }
                setRows(items);
            }
        } else {
            String name = currentApp != null ? currentApp.label : "";
            setRows(new String[]{
                    "强制停止「" + name + "」",
                    "冻结（禁用）「" + name + "」",
                    "解冻（启用）「" + name + "」",
                    "清除应用数据「" + name + "」",
                    "卸载「" + name + "」",
                    "← 返回应用列表"
            });
        }
    }

    private static void handleClick(int pos) {
        if (screen == SCREEN_MENU) {
            if (pos == 0) {
                setScreen(SCREEN_APPS);
                loadAppsIfNeeded();
            } else if (pos == 1) {
                if (!PrivilegedExecutor.canExecute()) {
                    toast(PrivilegedExecutor.noPrivilegeHint());
                    return;
                }
                run("一键清理", "am kill-all", "所有后台应用");
            } else {
                toast("通道：" + PrivilegedExecutor.currentMode()
                        + (PrivilegedExecutor.canExecute() ? "（可用）" : "（不可用）\n" + PrivilegedExecutor.noPrivilegeHint()));
            }
        } else if (screen == SCREEN_APPS) {
            if (apps.isEmpty()) return;
            currentApp = apps.get(pos);
            setScreen(SCREEN_ACTIONS);
        } else {
            if (pos == 5 || currentApp == null) {
                setScreen(SCREEN_APPS);
                return;
            }
            String pkg = currentApp.packageName;
            String label = currentApp.label;
            switch (pos) {
                case 0:
                    run("强制停止", "am force-stop " + pkg, label);
                    break;
                case 1:
                    run("冻结", "pm disable-user --user 0 " + pkg, label);
                    break;
                case 2:
                    run("解冻", "pm enable " + pkg, label);
                    break;
                case 3:
                    run("清除数据", "pm clear " + pkg, label);
                    break;
                default:
                    run("卸载", "pm uninstall --user 0 " + pkg, label);
            }
        }
    }

    private static void run(final String actionName, final String command, final String label) {
        if (appCtx == null) return;
        if (!PrivilegedExecutor.canExecute()) {
            toast(PrivilegedExecutor.noPrivilegeHint());
            return;
        }
        toast("正在执行：" + actionName + "…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final PrivilegedExecutor.Result r = PrivilegedExecutor.run(command);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        String text = actionName + "「" + label + "」" + (r.success ? "成功" : "失败")
                                + "（通道：" + r.mode + "）";
                        toast(text);
                        // 刷新应用列表，状态（已停用等）会变
                        new Thread(new Runnable() {
                            @Override
                            public void run() {
                                final List<AppScanner.AppInfo> fresh =
                                        AppScanner.thirdPartyOnly(AppScanner.scanAll(appCtx));
                                Collections.sort(fresh, new Comparator<AppScanner.AppInfo>() {
                                    @Override
                                    public int compare(AppScanner.AppInfo a, AppScanner.AppInfo b) {
                                        return a.label.compareToIgnoreCase(b.label);
                                    }
                                });
                                main.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        apps = fresh;
                                        if (screen == SCREEN_APPS || screen == SCREEN_ACTIONS) {
                                            setScreen(SCREEN_APPS);
                                        }
                                    }
                                });
                            }
                        }).start();
                    }
                });
            }
        }).start();
    }

    private static void loadAppsIfNeeded() {
        if (loading) return;
        if (!apps.isEmpty()) return;
        loading = true;
        if (screen == SCREEN_APPS) setRows(new String[]{"正在读取应用列表…"});
        final Context c = appCtx;
        if (c == null) {
            loading = false;
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<AppScanner.AppInfo> scanned;
                try {
                    scanned = AppScanner.thirdPartyOnly(AppScanner.scanAll(c));
                } catch (Throwable t) {
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            loading = false;
                            setRows(new String[]{"读取应用列表失败"});
                        }
                    });
                    return;
                }
                Collections.sort(scanned, new Comparator<AppScanner.AppInfo>() {
                    @Override
                    public int compare(AppScanner.AppInfo a, AppScanner.AppInfo b) {
                        return a.label.compareToIgnoreCase(b.label);
                    }
                });
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        apps = scanned;
                        loading = false;
                        if (screen == SCREEN_APPS) setScreen(SCREEN_APPS);
                    }
                });
            }
        }).start();
    }

    private static void toast(String text) {
        if (appCtx != null) {
            Toast.makeText(appCtx, text, Toast.LENGTH_LONG).show();
        }
    }
}

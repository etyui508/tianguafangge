/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * 紧急救机控制台。
 *
 * 场景：手机被可疑应用卡住时快速调出面板，对可疑应用强制停止 / 冻结 / 清数据。
 * 特权通道：优先 Shizuku（免 root），没有就走 root（su），都没有则提示并拒绝执行。
 */
public class EmergencyConsole {

    private final Activity activity;
    private final Handler main = new Handler(Looper.getMainLooper());
    private List<AppScanner.AppInfo> apps = new ArrayList<AppScanner.AppInfo>();
    private DialogInterface.OnDismissListener dismissListener;

    public EmergencyConsole(Activity activity) {
        this.activity = activity;
    }

    /** 控制台关闭后的回调（由按键/通知唤起时用来结束临时界面）。 */
    public EmergencyConsole setOnDismissListener(DialogInterface.OnDismissListener l) {
        this.dismissListener = l;
        return this;
    }

    /** 打开控制台：先加载第三方应用列表。 */
    public void show() {
        final AlertDialog loading = new AlertDialog.Builder(activity)
                .setCustomTitle(EmergencyUi.header(activity, R.drawable.ic_warning_w, true,
                        "紧急救机", "准备控制台"))
                .setView(EmergencyUi.loadingView(activity, "正在读取已安装应用列表…"))
                .setCancelable(true)
                .show();
        // 加载框的消失不回调，避免误结束界面

        new Thread(new Runnable() {
            @Override
            public void run() {
                apps = AppScanner.thirdPartyOnly(AppScanner.scanAll(activity));
                Collections.sort(apps, new Comparator<AppScanner.AppInfo>() {
                    @Override
                    public int compare(AppScanner.AppInfo a, AppScanner.AppInfo b) {
                        return a.label.compareToIgnoreCase(b.label);
                    }
                });
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        if (loading.isShowing()) loading.dismiss();
                        showMenu();
                    }
                });
            }
        }).start();
    }

    private void showMenu() {
        String[] entries = {
                "选择单个应用处理（停止 / 冻结 / 解冻 / 清数据 / 卸载）",
                "批量冻结应用",
                "批量解冻应用",
                "查看当前提权通道"
        };
        AlertDialog menu = new AlertDialog.Builder(activity)
                // 注意：AlertDialog 的 message 与列表是同一个内容位，同时设置会把列表挤掉，
                // 所以通道信息放在自定义标题里，列表位留给操作项。
                .setCustomTitle(EmergencyUi.header(activity, R.drawable.ic_warning_w, true,
                        "紧急救机控制台", "通道：" + PrivilegedExecutor.currentMode()))
                .setAdapter(EmergencyUi.menuAdapter(activity, entries, new int[]{
                        R.drawable.ic_scan_apps, R.drawable.ic_pause,
                        R.drawable.ic_play, R.drawable.ic_info}, null),
                        new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        switch (which) {
                            case 0:
                                showAppList();
                                break;
                            case 1:
                                showBatch("批量冻结", "pm disable-user --user 0 ");
                                break;
                            case 2:
                                showBatch("批量解冻", "pm enable ");
                                break;
                            default:
                                showModeInfo();
                        }
                    }
                })
                .setNegativeButton("关闭", null)
                .create();
        if (dismissListener != null) {
            menu.setOnDismissListener(dismissListener);
        }
        menu.show();
    }

    private void showModeInfo() {
        new AlertDialog.Builder(activity)
                .setTitle("提权通道")
                .setMessage(PrivilegedExecutor.noPrivilegeHint())
                .setPositiveButton("知道了", null)
                .show();
    }

    private void showAppList() {
        if (apps.isEmpty()) {
            Toast.makeText(activity, "未发现第三方应用", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(activity)
                .setCustomTitle(EmergencyUi.header(activity, R.drawable.ic_scan_apps, false,
                        "选择应用", apps.size() + " 个第三方应用"))
                .setAdapter(EmergencyUi.appAdapter(activity, apps), new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        showActions(apps.get(which));
                    }
                })
                .setNegativeButton("返回", null)
                .show();
    }

    private void showActions(final AppScanner.AppInfo info) {
        String[] actions = {"强制停止", "冻结（禁用）", "解冻（启用）", "清除应用数据", "卸载应用", "取消"};
        new AlertDialog.Builder(activity)
                .setCustomTitle(EmergencyUi.header(activity, R.drawable.ic_scan_apps, false,
                        info.label, info.packageName + " · " + (info.enabled ? "已启用" : "已停用")))
                .setAdapter(EmergencyUi.menuAdapter(activity, actions, new int[]{
                        R.drawable.ic_stop, R.drawable.ic_pause, R.drawable.ic_play,
                        R.drawable.ic_sweep, R.drawable.ic_delete, R.drawable.ic_close},
                        new boolean[]{false, false, false, true, true, false}),
                        new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String cmd;
                        String actionName;
                        switch (which) {
                            case 0:
                                cmd = "am force-stop " + info.packageName;
                                actionName = "强制停止";
                                break;
                            case 1:
                                cmd = "pm disable-user --user 0 " + info.packageName;
                                actionName = "冻结";
                                break;
                            case 2:
                                cmd = "pm enable " + info.packageName;
                                actionName = "解冻";
                                break;
                            case 3:
                                cmd = "pm clear " + info.packageName;
                                actionName = "清除数据";
                                break;
                            case 4:
                                cmd = "pm uninstall --user 0 " + info.packageName;
                                actionName = "卸载";
                                break;
                            default:
                                return;
                        }
                        confirmAndRun(actionName, cmd, info.label);
                    }
                })
                .show();
    }

    private void confirmAndRun(final String actionName, final String command, final String label) {
        if (!PrivilegedExecutor.canExecute()) {
            new AlertDialog.Builder(activity)
                    .setTitle("无法执行")
                    .setMessage(PrivilegedExecutor.noPrivilegeHint())
                    .setPositiveButton("知道了", null)
                    .show();
            return;
        }
        new AlertDialog.Builder(activity)
                .setTitle("确认" + actionName)
                .setMessage("将对「" + label + "」执行" + actionName + "，确定继续？")
                .setPositiveButton("确定", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        runCommand(actionName + "「" + label + "」", command);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 批量操作：多选列表。 */
    private void showBatch(final String title, final String prefix) {
        if (apps.isEmpty()) {
            Toast.makeText(activity, "未发现第三方应用", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!PrivilegedExecutor.canExecute()) {
            new AlertDialog.Builder(activity)
                    .setTitle("无法执行")
                    .setMessage(PrivilegedExecutor.noPrivilegeHint())
                    .setPositiveButton("知道了", null)
                    .show();
            return;
        }

        final String[] names = new String[apps.size()];
        final boolean[] checked = new boolean[apps.size()];
        for (int i = 0; i < apps.size(); i++) {
            names[i] = apps.get(i).label;
        }

        new AlertDialog.Builder(activity)
                .setCustomTitle(EmergencyUi.header(activity,
                        title.contains("解冻") ? R.drawable.ic_play : R.drawable.ic_pause, false,
                        title, "勾选要处理的应用"))
                .setMultiChoiceItems(names, checked, new DialogInterface.OnMultiChoiceClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which, boolean isChecked) {
                        checked[which] = isChecked;
                    }
                })
                .setPositiveButton("执行", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        final List<AppScanner.AppInfo> targets = new ArrayList<AppScanner.AppInfo>();
                        for (int i = 0; i < checked.length; i++) {
                            if (checked[i]) targets.add(apps.get(i));
                        }
                        if (targets.isEmpty()) {
                            Toast.makeText(activity, "未选择任何应用", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        Toast.makeText(activity, "正在批量执行…", Toast.LENGTH_SHORT).show();
                        new Thread(new Runnable() {
                            @Override
                            public void run() {
                                final StringBuilder result = new StringBuilder();
                                int done = 0;
                                int fail = 0;
                                for (AppScanner.AppInfo info : targets) {
                                    PrivilegedExecutor.Result r = PrivilegedExecutor.run(prefix + info.packageName);
                                    if (r.success) done++; else fail++;
                                    result.append(info.label).append("：")
                                            .append(r.success ? "成功" : "失败").append("\n");
                                }
                                final int fDone = done;
                                final int fFail = fail;
                                final String text = result.toString();
                                main.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        new AlertDialog.Builder(activity)
                                                .setTitle(title + "结果")
                                                .setMessage("成功 " + fDone + " 个，失败 " + fFail + " 个\n\n" + text)
                                                .setPositiveButton("知道了", null)
                                                .show();
                                    }
                                });
                            }
                        }).start();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void runCommand(final String title, final String command) {
        Toast.makeText(activity, "正在执行：" + title, Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final PrivilegedExecutor.Result r = PrivilegedExecutor.run(command);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        new AlertDialog.Builder(activity)
                                .setTitle(title)
                                .setMessage("通道：" + r.mode + "\n\n" + r.output)
                                .setPositiveButton("知道了", null)
                                .show();
                    }
                });
            }
        }).start();
    }
}

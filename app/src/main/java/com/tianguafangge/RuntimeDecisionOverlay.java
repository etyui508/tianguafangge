/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.provider.Settings;
import android.text.method.ScrollingMovementMethod;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * Modal system-overlay used by the runtime interception service.
 * It stays above other apps and requires an explicit allow or block decision.
 */
public final class RuntimeDecisionOverlay {

    public interface Listener {
        void onAllow();
        void onBlock();
        void onDelete();
        void onKeep();
    }

    private static Context appContext;
    private static WindowManager windowManager;
    private static LinearLayout root;
    private static TextView titleView;
    private static TextView subtitleView;
    private static TextView bodyView;
    private static LinearLayout actionRow;

    private RuntimeDecisionOverlay() {}

    public static boolean showDanger(
        Context context,
        final RuntimeInterceptionManager.Interception interception,
        final Listener listener
    ) {
        if (context == null || interception == null || listener == null) return false;
        appContext = context.getApplicationContext();
        if (!canOverlay(appContext)) return false;
        removeExisting();

        windowManager =
            (WindowManager) appContext.getSystemService(Context.WINDOW_SERVICE);

        LinearLayout box = new LinearLayout(appContext);
        box.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable background = new GradientDrawable();
        background.setColor(0xFFFFFFFF);
        background.setCornerRadius(EmergencyUi.dp(appContext, 24));
        background.setStroke(
            EmergencyUi.dp(appContext, 1),
            EmergencyUi.STROKE
        );
        box.setBackground(background);

        LinearLayout header = EmergencyUi.header(
            appContext,
            R.drawable.ic_warning_w,
            true,
            "危险脚本已被暂停",
            "脚本尚未继续执行，请确认检测证据"
        );
        titleView = (TextView) header.findViewWithTag("title");
        subtitleView = (TextView) header.findViewWithTag("subtitle");
        box.addView(header);

        ScrollView scroll = new ScrollView(appContext);
        scroll.setFillViewport(false);
        scroll.setVerticalScrollBarEnabled(false);
        bodyView = new TextView(appContext);
        bodyView.setText(interception.displayText());
        bodyView.setTextColor(EmergencyUi.INK);
        bodyView.setTextSize(13.5f);
        bodyView.setLineSpacing(EmergencyUi.dp(appContext, 2), 1f);
        bodyView.setTextIsSelectable(true);
        bodyView.setMovementMethod(new ScrollingMovementMethod());
        bodyView.setPadding(
            EmergencyUi.dp(appContext, 20),
            EmergencyUi.dp(appContext, 4),
            EmergencyUi.dp(appContext, 20),
            EmergencyUi.dp(appContext, 14)
        );
        scroll.addView(bodyView);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            EmergencyUi.dp(appContext, 360)
        );
        box.addView(scroll, scrollParams);

        actionRow = new LinearLayout(appContext);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setGravity(Gravity.CENTER_VERTICAL);
        actionRow.setPadding(
            EmergencyUi.dp(appContext, 16),
            EmergencyUi.dp(appContext, 0),
            EmergencyUi.dp(appContext, 16),
            EmergencyUi.dp(appContext, 18)
        );
        box.addView(actionRow);

        Button allow = actionButton("放行并继续", false);
        allow.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onAllow();
            }
        });
        Button block = actionButton("拦截并终止", true);
        block.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onBlock();
            }
        });
        addAction(allow);
        addAction(block);

        WindowManager.LayoutParams params = new WindowManager.LayoutParams(
            EmergencyUi.dp(appContext, 370),
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            android.graphics.PixelFormat.TRANSLUCENT
        );
        params.gravity = Gravity.CENTER_HORIZONTAL | Gravity.TOP;
        params.y = EmergencyUi.dp(appContext, 52);

        root = box;
        try {
            windowManager.addView(root, params);
            return true;
        } catch (Throwable ignored) {
            root = null;
            return false;
        }
    }

    public static void showBlocked(
        Context context,
        final RuntimeInterceptionManager.Interception interception,
        final Listener listener
    ) {
        if (context != null) appContext = context.getApplicationContext();
        if (root == null || bodyView == null || actionRow == null) {
            showDanger(context, interception, listener);
        }
        if (root == null) return;

        if (titleView != null) titleView.setText("危险脚本已拦截");
        if (subtitleView != null) {
            subtitleView.setText(
                interception.blockStatus == null || interception.blockStatus.isEmpty()
                    ? "是否删除脚本文件？"
                    : interception.blockStatus
            );
        }
        if (bodyView != null) {
            bodyView.setText(
                interception.displayText()
                    + "\n拦截结果："
                    + (interception.blockStatus == null
                        ? "已终止"
                        : interception.blockStatus)
                    + "\n\n是否删除该脚本文件？\n删除后文件无法恢复。"
            );
        }

        actionRow.removeAllViews();
        Button keep = actionButton("保留文件", false);
        keep.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onKeep();
            }
        });
        Button delete = actionButton("删除文件", true);
        delete.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onDelete();
            }
        });
        addAction(keep);
        addAction(delete);
    }

    public static void dismiss() {
        removeExisting();
    }

    private static Button actionButton(String text, boolean danger) {
        Button button = new Button(appContext);
        button.setText(text);
        button.setTextSize(14);
        button.setAllCaps(false);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setTextColor(danger ? 0xFFFFFFFF : EmergencyUi.INK);
        button.setBackground(EmergencyUi.round(
            appContext,
            danger ? EmergencyUi.RED : EmergencyUi.SURFACE_ALT,
            14
        ));
        button.setMinHeight(EmergencyUi.dp(appContext, 48));
        return button;
    }

    private static void addAction(Button button) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
            0,
            LinearLayout.LayoutParams.WRAP_CONTENT,
            1f
        );
        params.setMargins(
            EmergencyUi.dp(appContext, 5),
            0,
            EmergencyUi.dp(appContext, 5),
            0
        );
        actionRow.addView(button, params);
    }

    private static boolean canOverlay(Context context) {
        try {
            return Settings.canDrawOverlays(context);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void removeExisting() {
        if (root != null && windowManager != null) {
            try {
                windowManager.removeView(root);
            } catch (Throwable ignored) {
            }
        }
        root = null;
        bodyView = null;
        actionRow = null;
        titleView = null;
        subtitleView = null;
    }
}

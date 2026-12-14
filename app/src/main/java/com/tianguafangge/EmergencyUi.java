/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListAdapter;
import android.widget.ProgressBar;
import android.widget.TextView;

import java.util.List;

/**
 * 紧急救机界面（对话框版 EmergencyConsole、悬浮窗版 EmergencyOverlay）共用的外观工具。
 * 只负责"长什么样"，不包含任何业务逻辑。
 */
final class EmergencyUi {

    static final int INK = 0xFF14231C;
    static final int INK2 = 0xFF55655C;
    static final int INK3 = 0xFF8B988F;
    static final int GREEN = 0xFF0E9F6E;
    static final int GREEN_SOFT = 0xFFE5F5EC;
    static final int RED = 0xFFE0443E;
    static final int RED_DARK = 0xFFB42318;
    static final int RED_SOFT = 0xFFFDEDEB;
    static final int AMBER = 0xFF9A6700;
    static final int AMBER_SOFT = 0xFFFFF4DB;
    static final int STROKE = 0xFFE1E9E4;
    static final int SURFACE_ALT = 0xFFF2F6F3;

    private EmergencyUi() {}

    static int dp(Context c, float v) {
        return (int) (v * c.getResources().getDisplayMetrics().density + 0.5f);
    }

    static GradientDrawable round(Context c, int color, float radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(c, radiusDp));
        return d;
    }

    /** 取矢量图标并按颜色着色，统一 22dp。 */
    static Drawable icon(Context c, int res, int color) {
        Drawable d = c.getResources().getDrawable(res, c.getTheme()).mutate();
        d.setTint(color);
        int s = dp(c, 22);
        d.setBounds(0, 0, s, s);
        return d;
    }

    /** 带图标圆底的标题区：用作 AlertDialog 的 customTitle，或悬浮窗顶部。 */
    static LinearLayout header(Context c, int iconRes, boolean danger, CharSequence title, CharSequence subtitle) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(c, 20), dp(c, 20), dp(c, 20), dp(c, 12));

        FrameLayout badge = new FrameLayout(c);
        GradientDrawable oval = new GradientDrawable();
        oval.setShape(GradientDrawable.OVAL);
        oval.setColor(danger ? RED_SOFT : GREEN_SOFT);
        badge.setBackground(oval);
        ImageView iv = new ImageView(c);
        iv.setImageDrawable(icon(c, iconRes, danger ? RED : GREEN));
        FrameLayout.LayoutParams ip = new FrameLayout.LayoutParams(dp(c, 22), dp(c, 22), Gravity.CENTER);
        badge.addView(iv, ip);
        row.addView(badge, new LinearLayout.LayoutParams(dp(c, 42), dp(c, 42)));

        LinearLayout col = new LinearLayout(c);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        cp.leftMargin = dp(c, 14);
        row.addView(col, cp);

        TextView t = new TextView(c);
        t.setTag("title");
        t.setText(title);
        t.setTextColor(INK);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        col.addView(t, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView s = new TextView(c);
        s.setTag("subtitle");
        s.setText(subtitle);
        s.setTextColor(INK2);
        s.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sp.topMargin = dp(c, 2);
        col.addView(s, sp);
        return row;
    }

    /** 第一行正常、后续行变小变灰（应用名 + 包名）。 */
    static CharSequence twoLine(String text) {
        int nl = text.indexOf('\n');
        if (nl < 0) return text;
        SpannableStringBuilder sb = new SpannableStringBuilder(text);
        sb.setSpan(new StyleSpan(Typeface.BOLD), 0, nl, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        sb.setSpan(new RelativeSizeSpan(0.8f), nl + 1, text.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        sb.setSpan(new ForegroundColorSpan(INK3), nl + 1, text.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return sb;
    }

    /** 单个菜单行：左图标 + 文字。iconRes 为 0 则不显示图标。 */
    static TextView rowView(Context c, View convert, CharSequence text, int iconRes, boolean danger) {
        TextView tv;
        if (convert instanceof TextView) {
            tv = (TextView) convert;
        } else {
            tv = new TextView(c);
            tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
            tv.setGravity(Gravity.CENTER_VERTICAL);
            tv.setMinHeight(dp(c, 52));
            tv.setPadding(dp(c, 20), dp(c, 12), dp(c, 20), dp(c, 12));
            tv.setCompoundDrawablePadding(dp(c, 14));
            tv.setLineSpacing(dp(c, 2), 1f);
        }
        tv.setTextColor(danger ? RED_DARK : INK);
        tv.setText(text);
        if (iconRes != 0) {
            tv.setCompoundDrawablesRelative(icon(c, iconRes, danger ? RED : GREEN), null, null, null);
        } else {
            tv.setCompoundDrawablesRelative(null, null, null, null);
        }
        return tv;
    }

    /** 对话框里的操作菜单适配器（点击行为仍由调用方的 OnClickListener 决定）。 */
    static ArrayAdapter<String> menuAdapter(final Context c, final String[] labels,
                                            final int[] icons, final boolean[] danger) {
        return new ArrayAdapter<String>(c, android.R.layout.simple_list_item_1, labels) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                int icon = (icons != null && position < icons.length) ? icons[position] : 0;
                boolean d = danger != null && position < danger.length && danger[position];
                return rowView(c, convertView, twoLine(getItem(position)), icon, d);
            }
        };
    }

    /** 应用列表适配器：应用名 + 风险等级标签 + 包名。 */
    static ListAdapter appAdapter(final Context c, final List<AppScanner.AppInfo> apps) {
        return new BaseAdapter() {
            @Override public int getCount() { return apps.size(); }
            @Override public Object getItem(int position) { return apps.get(position); }
            @Override public long getItemId(int position) { return position; }

            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                AppScanner.AppInfo info = apps.get(position);

                LinearLayout row = new LinearLayout(c);
                row.setOrientation(LinearLayout.VERTICAL);
                row.setMinimumHeight(dp(c, 56));
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(c, 20), dp(c, 10), dp(c, 20), dp(c, 10));

                LinearLayout top = new LinearLayout(c);
                top.setOrientation(LinearLayout.HORIZONTAL);
                top.setGravity(Gravity.CENTER_VERTICAL);

                TextView name = new TextView(c);
                name.setText(info.label);
                name.setTextColor(INK);
                name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
                name.setTypeface(Typeface.DEFAULT_BOLD);
                name.setSingleLine(true);
                name.setEllipsize(android.text.TextUtils.TruncateAt.END);
                top.addView(name, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                String lv = String.valueOf(info.level);
                int fg = GREEN;
                int bg = GREEN_SOFT;
                if (lv.contains("高") || lv.toUpperCase().contains("HIGH")) {
                    fg = RED_DARK;
                    bg = RED_SOFT;
                } else if (lv.contains("中") || lv.toUpperCase().contains("MED")) {
                    fg = AMBER;
                    bg = AMBER_SOFT;
                }
                TextView chip = new TextView(c);
                chip.setText(lv);
                chip.setTextColor(fg);
                chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
                chip.setTypeface(Typeface.DEFAULT_BOLD);
                chip.setBackground(round(c, bg, 10));
                chip.setPadding(dp(c, 8), dp(c, 2), dp(c, 8), dp(c, 2));
                LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                cp.leftMargin = dp(c, 8);
                top.addView(chip, cp);
                row.addView(top, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

                TextView pkg = new TextView(c);
                pkg.setText(info.enabled ? info.packageName
                        : c.getString(R.string.app_disabled_suffix, info.packageName));
                pkg.setTextColor(INK3);
                pkg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
                pkg.setSingleLine(true);
                pkg.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
                LinearLayout.LayoutParams pp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                pp.topMargin = dp(c, 2);
                row.addView(pkg, pp);
                return row;
            }
        };
    }

    /** 加载中提示：转圈 + 文字。 */
    static View loadingView(Context c, CharSequence text) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(c, 24), dp(c, 8), dp(c, 24), dp(c, 20));

        ProgressBar pb = new ProgressBar(c);
        pb.setIndeterminate(true);
        pb.setIndeterminateTintList(ColorStateList.valueOf(GREEN));
        row.addView(pb, new LinearLayout.LayoutParams(dp(c, 28), dp(c, 28)));

        TextView t = new TextView(c);
        t.setText(text);
        t.setTextColor(INK2);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        tp.leftMargin = dp(c, 16);
        row.addView(t, tp);
        return row;
    }
}

/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

/**
 * 服务器判定安装包被篡改后的阻断页：不可返回，只能去官网重新下载或退出。
 */
public final class IntegrityBlockActivity extends Activity {

    public static final String EXTRA_MESSAGE = "integrity_message";
    public static final String EXTRA_DOWNLOAD_URL = "integrity_download_url";
    private static final String DEFAULT_DOWNLOAD_URL =
        "https://xn--dly5e.top/tianguafangge-download.html";

    private String downloadUrl;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTitle(R.string.integrity_title);
        downloadUrl = getIntent() == null
            ? DEFAULT_DOWNLOAD_URL
            : getIntent().getStringExtra(EXTRA_DOWNLOAD_URL);
        if (downloadUrl == null || downloadUrl.trim().isEmpty()) {
            downloadUrl = DEFAULT_DOWNLOAD_URL;
        }
        String message = getIntent() == null
            ? null
            : getIntent().getStringExtra(EXTRA_MESSAGE);
        if (message == null || message.trim().isEmpty()) {
            message = getString(R.string.integrity_message);
        }
        setContentView(buildUi(message));
    }

    private View buildUi(String message) {
        int pad = dp(20);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFFF2F6F3);
        root.setGravity(Gravity.CENTER_VERTICAL);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText(R.string.integrity_title);
        title.setTextSize(22);
        title.setTextColor(0xFFB3261E);
        root.addView(title);

        TextView body = new TextView(this);
        body.setText(message + "\n\n" + getString(R.string.integrity_message));
        body.setTextSize(15);
        body.setTextColor(0xFF14231C);
        body.setPadding(0, dp(12), 0, dp(24));
        root.addView(body);

        Button download = new Button(this);
        download.setText(R.string.integrity_download);
        download.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(downloadUrl)));
                } catch (Exception e) {
                    Toast.makeText(
                        IntegrityBlockActivity.this,
                        downloadUrl,
                        Toast.LENGTH_LONG
                    ).show();
                }
            }
        });
        root.addView(download);

        Button exit = new Button(this);
        exit.setText(R.string.integrity_exit);
        exit.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finishAffinity();
                finish();
            }
        });
        root.addView(exit);

        return root;
    }

    @Override
    public void onBackPressed() {
        // 不响应返回键，避免绕过阻断页。
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}

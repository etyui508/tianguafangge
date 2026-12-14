/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.util.Collections;

public final class CloudflareChallengeActivity extends Activity {

    public static final String EXTRA_ERROR = "challenge_error";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private WebView webView;
    private int checks;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTitle("Cloudflare 人机验证");
        setContentView(buildUi());
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true);
        configureWebView();
        webView.loadUrl(
            CloudflareSession.CHALLENGE_URL,
            Collections.singletonMap("X-API-Key", CloudflareSession.MOBILE_API_KEY)
        );
    }

    private View buildUi() {
        int pad = dp(14);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFFF2F6F3);

        TextView hint = new TextView(this);
        hint.setText("完成下方验证后会自动返回并重试。验证只用于放行本机 API 请求。");
        hint.setTextSize(14);
        hint.setTextColor(0xFF14231C);
        hint.setPadding(pad + dp(2), pad, pad + dp(2), pad);
        hint.setLineSpacing(dp(2), 1f);
        hint.setBackground(EmergencyUi.round(this, 0xFFFFFFFF, 18));
        LinearLayout.LayoutParams hintParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintParams.setMargins(pad, pad, pad, 0);
        root.addView(hint, hintParams);

        webView = new WebView(this);
        LinearLayout.LayoutParams webParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            0,
            1f
        );
        webParams.topMargin = dp(12);
        root.addView(webView, webParams);

        Button close = new Button(this);
        close.setText(getString(R.string.j_073));
        close.setAllCaps(false);
        close.setTextColor(EmergencyUi.INK2);
        close.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        close.setStateListAnimator(null);
        close.setBackground(EmergencyUi.round(this, EmergencyUi.GREEN_SOFT, 16));
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finishWithResult(false);
            }
        });
        LinearLayout.LayoutParams closeParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(52)
        );
        closeParams.setMargins(pad, dp(8), pad, dp(12));
        root.addView(close, closeParams);
        return root;
    }

    private void configureWebView() {
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setUserAgentString(CloudflareSession.USER_AGENT);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        webView.setBackgroundColor(Color.WHITE);
        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                checks = 0;
                handler.removeCallbacks(checkVerification);
                handler.postDelayed(checkVerification, 500L);
            }
        });
    }

    private final Runnable checkVerification = new Runnable() {
        @Override
        public void run() {
            if (webView == null) return;
            webView.evaluateJavascript(
                "(function(){try{"
                    + "var text=document.body?document.body.innerText:'';"
                    + "var data=JSON.parse(text);"
                    + "if(data&&data.ok===true&&data.verified===true)return 1;"
                    + "if(data&&data.错误码==='HUMAN_QUOTA_WINDOW_ACTIVE')return 2;"
                    + "return 0;"
                    + "}catch(e){return 0}})()",
                value -> {
                    boolean verifiedByServer = "1".equals(value);
                    if (verifiedByServer) {
                        CookieManager.getInstance().flush();
                        CloudflareSession.clearChallenge();
                        Toast.makeText(
                            CloudflareChallengeActivity.this,
                            "验证完成，正在重试请求",
                            Toast.LENGTH_SHORT
                        ).show();
                        handler.postDelayed(new Runnable() {
                            @Override
                            public void run() {
                                finishWithResult(true);
                            }
                        }, 500L);
                        return;
                    }
                    if ("2".equals(value)) {
                        Toast.makeText(
                            CloudflareChallengeActivity.this,
                            "本验证周期扫描配额已经用完，请等待配额重置",
                            Toast.LENGTH_LONG
                        ).show();
                        finishWithError("本验证周期扫描配额已经用完");
                        return;
                    }
                    checks++;
                    if (checks < 120) {
                        handler.postDelayed(checkVerification, 500L);
                    } else {
                        Toast.makeText(
                            CloudflareChallengeActivity.this,
                            "仍未收到服务端验证成功结果，请重新点击验证或取消",
                            Toast.LENGTH_LONG
                        ).show();
                    }
                }
            );
        }
    };

    private void finishWithResult(boolean success) {
        handler.removeCallbacks(checkVerification);
        setResult(success ? RESULT_OK : RESULT_CANCELED);
        finish();
    }

    private void finishWithError(String message) {
        handler.removeCallbacks(checkVerification);
        setResult(
            RESULT_CANCELED,
            new android.content.Intent().putExtra(EXTRA_ERROR, message)
        );
        finish();
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        if (webView != null) {
            webView.stopLoading();
            webView.loadUrl("about:blank");
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }
}

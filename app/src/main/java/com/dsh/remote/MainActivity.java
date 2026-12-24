package com.dsh.remote;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/**
 * 大肥鱼远控 —— 极薄的 WebView 外壳。
 *
 * 所有业务逻辑都在 assets/index.html + assets/app.js 里（用官方协议包做加密和组帧）。
 * 这样在 GitHub Actions 里编译时不需要 Kotlin、不需要任何第三方依赖，构建最稳。
 */
public class MainActivity extends Activity {

    private WebView webView;
    private long lastUpdateCheck = 0;
    private ValueCallback<Uri[]> filePathCallback;
    private static final int REQUEST_FILE_CHOOSER = 5101;

    /** 打开/回到前台时检查更新；30 秒内不重复弹，避免叠弹窗。 */
    private void checkUpdateIfStale() {
        long now = System.currentTimeMillis();
        if (now - lastUpdateCheck < 30_000) return;
        lastUpdateCheck = now;
        UpdateManager.check(this);
    }

    /** 把字符串安全地嵌进 JS 单引号字符串里。 */
    private static String jsStr(String s) {
        if (s == null) s = "";
        return s.replace("\\", "\\\\").replace("'", "\\'")
                .replace("\n", "\\n").replace("\r", "");
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#12121c"));
        setContentView(webView);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(true);
        // 允许 file:// 页面连接 wss:// 中继（WebSocket 不走同源限制，但有些 WebView 版本需要这个）
        s.setAllowUniversalAccessFromFileURLs(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);

        // 链接（Markdown 里的 http/https/mailto）交给系统浏览器/邮件处理，别把 WebView 本身导航走
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return openExternal(request.getUrl());
            }

            @Override
            @SuppressWarnings("deprecation")
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return openExternal(Uri.parse(url));
            }
        });

        // 发图：<input type="file"> 需要 WebChromeClient 弹出系统相册选择器（SAF，不需要存储权限）
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, WebChromeClient.FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                    filePathCallback = null;
                }
                filePathCallback = callback;
                try {
                    Intent intent = params.createIntent();
                    if (params.getMode() == WebChromeClient.FileChooserParams.MODE_OPEN_MULTIPLE) {
                        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    }
                    startActivityForResult(intent, REQUEST_FILE_CHOOSER);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    if (callback != null) callback.onReceiveValue(null);
                    return false;
                }
            }
        });

        webView.loadUrl("file:///android_asset/index.html");

        // 前台服务保活：切后台时尽量不让系统冻结 WebView 与 WebSocket
        try {
            Intent svc = new Intent(this, KeepAliveService.class);
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        } catch (Exception ignored) {
        }

        // 页面上的「更新」按钮走这里；updateLog 把更新过程推给页面日志栏
        // （注意：JS 注入的方法名不能以 on 开头，WebView 会屏蔽）
        webView.addJavascriptInterface(new Object() {
            @android.webkit.JavascriptInterface
            public void checkUpdate() {
                // 手动点「更新」：没新版/检查失败都要有反馈
                runOnUiThread(() -> UpdateManager.check(MainActivity.this, true));
            }

            @android.webkit.JavascriptInterface
            public void updateLog(String msg) {
                try {
                    webView.evaluateJavascript(
                            "window.__onUpdateLog && window.__onUpdateLog('" + jsStr(msg) + "')", null);
                } catch (Exception ignored) {
                }
            }
        }, "dshApp");

        // 原生更新流程的每一步，也同步进页面日志栏，方便排查
        UpdateManager.setListener(msg -> runOnUiThread(() -> {
            try {
                webView.evaluateJavascript(
                        "window.__onUpdateLog && window.__onUpdateLog('" + jsStr(msg) + "')", null);
            } catch (Exception ignored) {
            }
        }));

        // 启动时静默查一次有没有新版本；顺便清理 24 小时前的旧更新包
        UpdateManager.cleanupStale(this);
        checkUpdateIfStale();
    }

    /** http/https/mailto 走系统外部应用；应用内 file:// 页面保持默认行为。 */
    private boolean openExternal(Uri uri) {
        if (uri == null) return false;
        String scheme = uri.getScheme();
        if ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme) || "mailto".equalsIgnoreCase(scheme)) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, uri));
            } catch (Exception ignored) {
            }
            return true;
        }
        return false;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQUEST_FILE_CHOOSER) {
            Uri[] results = null;
            if (resultCode == Activity.RESULT_OK && data != null) {
                ClipData clip = data.getClipData();
                if (clip != null && clip.getItemCount() > 0) {
                    int count = Math.min(clip.getItemCount(), 12);
                    results = new Uri[count];
                    for (int i = 0; i < count; i++) results[i] = clip.getItemAt(i).getUri();
                } else if (data.getData() != null) {
                    results = new Uri[] { data.getData() };
                }
            }
            if (filePathCallback != null) {
                filePathCallback.onReceiveValue(results);
                filePathCallback = null;
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 每次回到前台都看看有没有新版本（会话页的「更新」按钮也能手动触发）
        checkUpdateIfStale();
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}

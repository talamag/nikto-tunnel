package ir.nikto.tunnel.pilot;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final String PILOT = "";
    private static final String PROBE_PAGE = "https://example.com/";
    private static final String[] MODES = {"packet", "stream", "auto"};
    private static final int CERTIFICATE_REQUEST = 11;
    private static final int QR_REQUEST = 12;
    private static final int INK = 0xFFF4F8F7;
    private static final int MUTED = 0xFFAABFBA;
    private static final int ACCENT = 0xFF62E6B5;
    private static final int BACKGROUND = 0xFF0D1D1C;
    private static final int SURFACE = 0xFF18302D;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private FrameLayout root;
    private ScrollView home;
    private EditText endpoint;
    private EditText key;
    private Spinner mode;
    private TextView network;
    private TextView status;
    private Button connect;
    private Button browse;
    private Button certificateButton;
    private Button scanQrButton;
    private String importedCertificate;
    private Engine engine;
    private boolean ready;
    private WebView webView;
    private EditText webAddress;
    private TextView webStatus;
    private Button go;

    @Override public void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        getWindow().setStatusBarColor(BACKGROUND);
        getWindow().setNavigationBarColor(BACKGROUND);
        root = new FrameLayout(this);
        root.setBackgroundColor(BACKGROUND);
        root.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            root.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets padding = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() |
                        WindowInsets.Type.ime());
                view.setPadding(padding.left, padding.top, padding.right, padding.bottom);
                return insets;
            });
        }
        setContentView(root);
        buildHome();
        show(home);
    }

    @Override protected void onResume() {
        super.onResume();
        if (network != null) network.setText(networkType());
    }

    private void buildHome() {
        home = new ScrollView(this);
        LinearLayout content = column(22);
        home.addView(content);
        content.addView(text("تونل نیکتو", 31, INK, true), row(16));
        network = text(networkType(), 14, MUTED, false);
        content.addView(network, row(20));

        LinearLayout panel = column(16);
        panel.setBackground(shaped(SURFACE, 18));
        content.addView(panel, row(18));
        status = text("قطع", 18, INK, true);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        status.setTextIsSelectable(true);
        panel.addView(status, row(12));
        connect = button("اتصال و تست");
        connect.setOnClickListener(view -> {
            if (engine == null) start(); else disconnect();
        });
        panel.addView(connect, row(5));
        browse = button("مرورگر آزمایشی");
        browse.setVisibility(View.GONE);
        browse.setOnClickListener(view -> showBrowser());
        panel.addView(browse, row(0));

        content.addView(text("رلهٔ آزمایشی", 19, INK, true), row(8));
        content.addView(text("نشانی HTTPS رله", 14, MUTED, false), row(3));
        endpoint = field("https://relay.example.org:8443", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        content.addView(endpoint, row(12));
        content.addView(text("کلید دسترسی", 14, MUTED, false), row(3));
        key = field("کلید ۶۴ کاراکتری", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        key.setSaveEnabled(false);
        key.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        key.setImeOptions(EditorInfo.IME_ACTION_DONE);
        key.setOnEditorActionListener((view, action, event) -> {
            if (action != EditorInfo.IME_ACTION_DONE) return false;
            if (engine == null) start();
            return true;
        });
        content.addView(key, row(4));
        scanQrButton = button("اسکن QR کلید");
        scanQrButton.setOnClickListener(view -> {
            hideKeyboard(key);
            startActivityForResult(new Intent(this, QrScannerActivity.class), QR_REQUEST);
        });
        content.addView(scanQrButton, row(14));
        content.addView(text("حالت انتقال", 14, MUTED, false), row(3));
        mode = new Spinner(this);
        ArrayAdapter<String> choices = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"بسته‌ای", "پیوسته", "خودکار"});
        choices.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        mode.setAdapter(choices);
        mode.setMinimumHeight(dp(48));
        content.addView(mode, row(12));
        certificateButton = button("انتخاب گواهی خصوصی رله");
        certificateButton.setOnClickListener(view -> pickCertificate());
        content.addView(certificateButton, row(14));
        content.addView(text("این نسخه فقط ترافیک داخل نیکتو را عبور می‌دهد.", 13, MUTED, false), row(0));
    }

    private void start() {
        if (engine != null) return;
        String address = endpoint.getText().toString().trim();
        String secret = key.getText().toString().trim();
        Uri uri = Uri.parse(address);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null ||
                QrKeyDecoder.relayKey(secret) == null) {
            showStatus("نشانی HTTPS و کلید ۶۴ کاراکتری را بررسی کن.", false);
            return;
        }
        String ca = importedCertificate;
        final String certificate = ca == null ? "" : ca;
        String selectedMode = MODES[mode.getSelectedItemPosition()];
        Engine active = new Engine(getApplicationInfo().nativeLibraryDir);
        engine = active;
        hideKeyboard(key);
        updateControls();
        showStatus("در حال تست HTTPS از رله…", false);
        worker.execute(() -> {
            try {
                JSONObject answer = active.start(address, secret, certificate, selectedMode);
                runOnUiThread(() -> showConnectionResult(active, answer));
            } catch (IOException | JSONException error) {
                runOnUiThread(() -> failConnection(active, "اجرای هستهٔ نیکتو روی گوشی ممکن نشد."));
            }
        });
    }

    private void showConnectionResult(Engine active, JSONObject answer) {
        if (engine != active) return;
        if (!answer.optBoolean("ok")) {
            failConnection(active, connectionReport(answer));
            return;
        }
        ready = true;
        network.setText(networkType());
        showStatus("اتصال آزمایشی برقرار است\n" + resultTiming(answer), true);
        updateControls();
    }

    private void failConnection(Engine active, String message) {
        if (engine != active) return;
        disconnect();
        showStatus(message, false);
    }

    private void disconnect() {
        if (engine != null) engine.stop();
        engine = null;
        ready = false;
        showStatus("قطع", false);
        updateControls();
    }

    private void updateControls() {
        boolean editing = engine == null;
        endpoint.setEnabled(editing);
        key.setEnabled(editing);
        mode.setEnabled(editing);
        certificateButton.setEnabled(editing);
        scanQrButton.setEnabled(editing);
        connect.setText(editing ? "اتصال و تست" : "قطع اتصال");
        browse.setVisibility(ready ? View.VISIBLE : View.GONE);
    }

    private void showBrowser() {
        if (!ready) return;
        LinearLayout browser = column(13);
        Button back = button("بازگشت به اتصال");
        back.setOnClickListener(view -> closeBrowser());
        browser.addView(back, row(8));
        webAddress = field("نشانی HTTPS", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        webAddress.setText(PROBE_PAGE);
        webAddress.setImeOptions(EditorInfo.IME_ACTION_GO);
        webAddress.setOnEditorActionListener((view, action, event) -> {
            if (action != EditorInfo.IME_ACTION_GO) return false;
            openPage(webAddress.getText().toString());
            return true;
        });
        browser.addView(webAddress, row(4));
        go = button("باز کردن صفحه");
        go.setOnClickListener(view -> openPage(webAddress.getText().toString()));
        browser.addView(go, row(6));
        webStatus = text("نمایش آزمایشی متن صفحهٔ HTTPS", 13, MUTED, false);
        webStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        browser.addView(webStatus, row(9));
        webView = new WebView(this);
        webView.setBackgroundColor(Color.WHITE);
        webView.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        webView.getSettings().setJavaScriptEnabled(false);
        webView.getSettings().setAllowFileAccess(false);
        webView.getSettings().setAllowContentAccess(false);
        webView.getSettings().setBlockNetworkLoads(true);
        webView.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (request.isForMainFrame() && request.hasGesture()) openPage(request.getUrl().toString());
                return true;
            }

            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                String scheme = request.getUrl().getScheme();
                if ("http".equals(scheme) || "https".equals(scheme)) {
                    return new WebResourceResponse("text/plain", "UTF-8", new ByteArrayInputStream(new byte[0]));
                }
                return null;
            }
        });
        browser.addView(webView, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1));
        show(browser);
        openPage(PROBE_PAGE);
    }

    private void openPage(String address) {
        if (!ready || webView == null || !go.isEnabled()) return;
        String trimmed = address.trim();
        String url = trimmed.contains("://") ? trimmed : "https://" + trimmed;
        Uri parsed = Uri.parse(url);
        if (!"https".equals(parsed.getScheme()) || parsed.getHost() == null || parsed.getUserInfo() != null) {
            webStatus.setText("یک نشانی معتبر HTTPS وارد کن.");
            return;
        }
        Engine active = engine;
        WebView current = webView;
        go.setEnabled(false);
        hideKeyboard(webAddress);
        webStatus.setText("در حال دریافت صفحه از رله…");
        worker.execute(() -> {
            try {
                JSONObject reply = active.open(url);
                runOnUiThread(() -> showPage(active, current, reply));
            } catch (IOException | JSONException error) {
                runOnUiThread(() -> {
                    if (engine != active || webView != current) return;
                    go.setEnabled(true);
                    webStatus.setText("دریافت صفحه از رله ممکن نشد.");
                });
            }
        });
    }

    private void showPage(Engine active, WebView current, JSONObject answer) {
        if (engine != active || webView != current) return;
        go.setEnabled(true);
        if (!answer.optBoolean("ok")) {
            webStatus.setText(resultError(answer));
            return;
        }
        String finalAddress = answer.optString("url");
        byte[] bytes = Base64.decode(answer.optString("body"), Base64.DEFAULT);
        Charset charset = StandardCharsets.UTF_8;
        try { charset = Charset.forName(answer.optString("charset", "UTF-8")); }
        catch (IllegalArgumentException ignored) { /* Use UTF-8. */ }
        String content = new String(bytes, charset);
        String mimeType = answer.optString("mime", "text/html");
        if ("text/plain".equals(mimeType)) {
            content = "<meta charset=utf-8><pre style='white-space:pre-wrap'>" +
                    android.text.TextUtils.htmlEncode(content) + "</pre>";
        }
        webAddress.setText(finalAddress);
        current.loadDataWithBaseURL(finalAddress, content, "text/html", "UTF-8", null);
        webStatus.setText(resultTiming(answer));
    }

    private void closeBrowser() {
        if (webView != null) {
            webView.stopLoading();
            ((LinearLayout) webView.getParent()).removeView(webView);
            webView.destroy();
            webView = null;
        }
        show(home);
    }

    private void pickCertificate() {
        if (engine != null) return;
        new android.app.AlertDialog.Builder(this)
                .setTitle("گواهی رله")
                .setItems(new String[]{"انتخاب فایل PEM", "استفاده از گواهی پیش‌فرض"}, (dialog, which) -> {
                    if (which == 0) {
                        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                        picker.addCategory(Intent.CATEGORY_OPENABLE);
                        picker.setType("*/*");
                        startActivityForResult(picker, CERTIFICATE_REQUEST);
                    } else {
                        importedCertificate = null;
                        certificateButton.setText("انتخاب گواهی خصوصی رله");
                    }
                }).show();
    }

    @Override protected void onActivityResult(int request, int result, Intent intent) {
        super.onActivityResult(request, result, intent);
        if (result != RESULT_OK || intent == null || engine != null) return;
        if (request == QR_REQUEST) {
            String scannedKey = QrKeyDecoder.relayKey(intent.getStringExtra(QrScannerActivity.EXTRA_KEY));
            if (scannedKey != null) {
                key.setText(scannedKey);
                showStatus("کلید وارد شد. برای شروع «اتصال و تست» را بزن.", false);
            }
            return;
        }
        if (request != CERTIFICATE_REQUEST) return;
        try (InputStream cert = getContentResolver().openInputStream(intent.getData())) {
            importedCertificate = readCertificate(cert);
            certificateButton.setText("گواهی خصوصی انتخاب شد");
        } catch (IOException | SecurityException error) {
            showStatus("فایل باید گواهی عمومی PEM باشد و از ۶۴ کیلوبایت بزرگ‌تر نباشد.", false);
        }
    }

    private static String readCertificate(InputStream source) throws IOException {
        if (source == null) throw new IOException("missing certificate");
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        for (int count; (count = source.read(buffer)) != -1; ) {
            if (data.size() + count > 65536) throw new IOException("certificate size");
            data.write(buffer, 0, count);
        }
        String pem = new String(data.toByteArray(), StandardCharsets.UTF_8);
        if (!pem.contains("-----BEGIN CERTIFICATE-----") || pem.indexOf(0) >= 0 ||
                pem.contains("PRIVATE KEY-----")) throw new IOException("invalid certificate");
        return pem;
    }

    @Override public void onBackPressed() {
        if (webView != null) closeBrowser(); else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        if (webView != null) closeBrowser();
        if (engine != null) engine.stop();
        engine = null;
        worker.shutdownNow();
        super.onDestroy();
    }

    private String networkType() {
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        NetworkCapabilities caps = manager.getNetworkCapabilities(manager.getActiveNetwork());
        if (caps == null) return "شبکه در دسترس نیست";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "شبکهٔ فعلی · VPN فعال";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "شبکهٔ فعلی · اینترنت همراه";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "شبکهٔ فعلی · وای‌فای";
        return "شبکهٔ فعلی · اتصال اینترنت";
    }

    private static String resultError(JSONObject reply) {
        int status = reply.optInt("status");
        if (status != 0 && (status < 200 || status >= 300)) return "خطای مقصد · HTTP " + status;
        switch (reply.optString("error")) {
            case "page exceeds the preview limit or was interrupted":
                return "صفحه بزرگ‌تر از حد نمایش است یا دریافت آن قطع شد.";
            case "destination did not return an HTML or text page":
                return "مقصد صفحهٔ متنی یا HTML برنگرداند.";
            case "CA file contains no PEM certificates":
                return "گواهی واردشده خوانده نشد.";
            default:
                return "تست HTTPS از رله موفق نشد. نشانی، کلید و گواهی را بررسی کن.";
        }
    }

    private String connectionReport(JSONObject reply) {
        JSONArray checks = reply.optJSONArray("checks");
        if (checks == null || checks.length() == 0) return resultError(reply);
        StringBuilder report = new StringBuilder("تست از رله ناموفق بود\n");
        report.append(networkType()).append(" · ").append(mode.getSelectedItem());
        for (int index = 0; index < checks.length(); index++) {
            JSONObject step = checks.optJSONObject(index);
            if (step == null) continue;
            report.append('\n').append(stageLabel(step.optString("stage")));
            report.append(" · ").append(reasonLabel(step.optString("reason")));
            if (step.optInt("status") != 0) report.append(" (HTTP ").append(step.optInt("status")).append(')');
        }
        return report.toString();
    }

    private static String stageLabel(String stage) {
        switch (stage) {
            case "relay_dns": return "نام رله";
            case "relay_tcp": return "TCP رله";
            case "relay_tls": return "TLS رله";
            case "relay_http": return "پاسخ HTTPS رله";
            case "tunnel": return "نشست تونل";
            case "tunnel_recheck": return "تست دوبارهٔ نشست";
            case "destination_tls": return "TLS مقصد";
            case "destination_http": return "HTTPS مقصد";
            default: return "درخواست اولیه از مقصد";
        }
    }

    private static String reasonLabel(String reason) {
        switch (reason) {
            case "ok": return "برقرار";
            case "dns": return "نام resolve نشد";
            case "certificate": return "گواهی معتبر نبود";
            case "timeout": return "مهلت تمام شد";
            case "reset": return "اتصال ریست شد";
            case "refused": return "اتصال پذیرفته نشد";
            case "unreachable": return "مسیر در دسترس نبود";
            case "closed": return "اتصال زود بسته شد";
            case "target_rejected": return "رله اتصال به مقصد را باز نکرد";
            case "session_unavailable": return "پاسخ نشست معتبر نبود";
            case "http_status": return "خطای HTTP";
            default: return "ناموفق";
        }
    }

    private static String resultTiming(JSONObject reply) {
        return "HTTP " + reply.optInt("status") + " · " + reply.optLong("elapsedMs") + " میلی‌ثانیه";
    }

    private void showStatus(String message, boolean success) {
        status.setTextColor(success ? ACCENT : INK);
        status.setText(message);
    }

    private void show(View view) {
        root.removeAllViews();
        root.addView(view, new FrameLayout.LayoutParams(-1, -1));
        root.requestApplyInsets();
    }

    private void hideKeyboard(View view) {
        InputMethodManager keyboard = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        keyboard.hideSoftInputFromWindow(view.getWindowToken(), 0);
    }

    private LinearLayout column(int padding) {
        LinearLayout view = new LinearLayout(this);
        view.setOrientation(LinearLayout.VERTICAL);
        view.setGravity(Gravity.START);
        view.setPadding(dp(padding), dp(padding), dp(padding), dp(padding));
        return view;
    }

    private LinearLayout.LayoutParams row(int after) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.bottomMargin = dp(after);
        return params;
    }

    private TextView text(String message, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(message);
        view.setTextSize(size);
        view.setTextColor(color);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return view;
    }

    private EditText field(String hint, int type) {
        EditText view = new EditText(this);
        view.setHint(hint);
        view.setSingleLine(true);
        view.setInputType(type | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        view.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        view.setTextDirection(View.TEXT_DIRECTION_LTR);
        view.setTextColor(INK);
        view.setHintTextColor(MUTED);
        view.setMinHeight(dp(48));
        return view;
    }

    private Button button(String label) {
        Button view = new Button(this);
        view.setText(label);
        view.setAllCaps(false);
        view.setMinHeight(dp(49));
        view.setTextColor(0xFF082A21);
        view.setBackgroundTintList(new ColorStateList(
                new int[][]{{-android.R.attr.state_enabled}, {}},
                new int[]{MUTED, ACCENT}));
        return view;
    }

    private GradientDrawable shaped(int color, int radius) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(radius));
        return shape;
    }

    private int dp(int value) {
        return Math.round(getResources().getDisplayMetrics().density * value);
    }
}



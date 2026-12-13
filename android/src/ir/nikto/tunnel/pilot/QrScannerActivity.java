package ir.nikto.tunnel.pilot;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.Paint;
import android.graphics.RectF;
import android.hardware.Camera;
import android.os.Build;
import android.os.Bundle;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@SuppressWarnings("deprecation")
public final class QrScannerActivity extends Activity implements SurfaceHolder.Callback {
    static final String EXTRA_KEY = "ir.nikto.tunnel.pilot.QR_KEY";
    private static final int CAMERA_REQUEST = 21;
    private static final String AIM = "QR کلید رله را داخل کادر بگیر.";
    private final ExecutorService decoder = Executors.newSingleThreadExecutor();
    private SurfaceView preview;
    private TextView status;
    private Camera camera;
    private boolean resumed;
    private boolean surfaceReady;
    private int cameraId;
    private int width;
    private int height;

    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        layout.setBackgroundColor(0xFF0D1D1C);
        int margin = dp(16);
        layout.setPadding(margin, margin, margin, margin);
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            layout.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(bars.left + margin, bars.top + margin, bars.right + margin, bars.bottom + margin);
                return insets;
            });
        }

        Button back = new Button(this);
        back.setText("بازگشت");
        back.setOnClickListener(view -> finish());
        layout.addView(back);
        status = new TextView(this);
        status.setText(AIM);
        status.setTextSize(17);
        status.setTextColor(Color.WHITE);
        status.setPadding(0, dp(8), 0, dp(16));
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        layout.addView(status);

        FrameLayout window = new FrameLayout(this);
        preview = new SurfaceView(this);
        preview.getHolder().addCallback(this);
        window.addView(preview, new FrameLayout.LayoutParams(-1, -1));
        window.addView(new ScanFrame(), new FrameLayout.LayoutParams(-1, -1));
        layout.addView(window, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(layout);
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, CAMERA_REQUEST);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        startCamera();
    }

    @Override protected void onPause() {
        resumed = false;
        stopCamera();
        super.onPause();
    }

    @Override protected void onDestroy() {
        decoder.shutdownNow();
        super.onDestroy();
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request != CAMERA_REQUEST) return;
        if (results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            startCamera();
        } else {
            status.setText("برای اسکن QR، دسترسی دوربین را در تنظیمات نیکتو فعال کن.");
        }
    }

    @Override public void surfaceCreated(SurfaceHolder holder) {
        surfaceReady = true;
        startCamera();
    }

    @Override public void surfaceChanged(SurfaceHolder holder, int format, int w, int h) {
        if (camera != null) camera.setDisplayOrientation(displayOrientation(cameraId));
    }

    @Override public void surfaceDestroyed(SurfaceHolder holder) {
        surfaceReady = false;
        stopCamera();
    }

    private void startCamera() {
        if (camera != null || !resumed || !surfaceReady || isFinishing() ||
                checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return;
        cameraId = findCamera();
        if (cameraId < 0) {
            status.setText("روی این دستگاه دوربینی در دسترس نیست.");
            return;
        }
        try {
            camera = Camera.open(cameraId);
            camera.setErrorCallback((error, source) -> {
                if (camera == source) {
                    stopCamera();
                    status.setText("دسترسی به دوربین قطع شد. دوباره اسکن را باز کن.");
                }
            });
            Camera.Parameters parameters = camera.getParameters();
            parameters.setPreviewFormat(ImageFormat.NV21);
            Camera.Size size = previewSize(parameters);
            parameters.setPreviewSize(size.width, size.height);
            List<String> focus = parameters.getSupportedFocusModes();
            if (focus != null && focus.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) {
                parameters.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            }
            camera.setParameters(parameters);
            Camera.Size effectiveSize = camera.getParameters().getPreviewSize();
            width = effectiveSize.width;
            height = effectiveSize.height;
            camera.setDisplayOrientation(displayOrientation(cameraId));
            camera.setPreviewDisplay(preview.getHolder());
            camera.startPreview();
            status.setText(AIM);
            camera.setOneShotPreviewCallback(this::decodeFrame);
        } catch (IOException | RuntimeException error) {
            stopCamera();
            status.setText("راه‌اندازی دوربین ممکن نشد.");
        }
    }

    private void decodeFrame(byte[] frame, Camera source) {
        if (camera != source || isFinishing()) return;
        int w = width;
        int h = height;
        if (frame == null || frame.length < w * h) {
            queueFrame(source);
            return;
        }
        byte[] luma = Arrays.copyOf(frame, w * h);
        decoder.execute(() -> {
            String text = QrKeyDecoder.decode(luma, w, h);
            String key = QrKeyDecoder.relayKey(text);
            runOnUiThread(() -> {
                if (camera != source || isFinishing()) return;
                if (key != null) {
                    setResult(RESULT_OK, new Intent().putExtra(EXTRA_KEY, key));
                    finish();
                    return;
                }
                if (text != null) status.setText("این QR حاوی کلید ۶۴ کاراکتری رله نیست.");
                queueFrame(source);
            });
        });
    }

    private void queueFrame(Camera source) {
        preview.postDelayed(() -> {
            if (camera == source && resumed && !isFinishing()) {
                source.setOneShotPreviewCallback(this::decodeFrame);
            }
        }, 100);
    }

    private void stopCamera() {
        Camera active = camera;
        camera = null;
        if (active != null) active.release();
    }

    private static int findCamera() {
        Camera.CameraInfo info = new Camera.CameraInfo();
        int count = Camera.getNumberOfCameras();
        for (int id = 0; id < count; id++) {
            Camera.getCameraInfo(id, info);
            if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) return id;
        }
        return count > 0 ? 0 : -1;
    }

    private static Camera.Size previewSize(Camera.Parameters parameters) {
        Camera.Size best = parameters.getPreviewSize();
        List<Camera.Size> sizes = parameters.getSupportedPreviewSizes();
        if (sizes == null) return best;
        final int target = 1280 * 720;
        for (Camera.Size size : sizes) {
            if (Math.abs(size.width * size.height - target) < Math.abs(best.width * best.height - target)) {
                best = size;
            }
        }
        return best;
    }

    private int displayOrientation(int id) {
        Camera.CameraInfo info = new Camera.CameraInfo();
        Camera.getCameraInfo(id, info);
        int rotation = getWindowManager().getDefaultDisplay().getRotation();
        int screenDegrees = rotation == Surface.ROTATION_90 ? 90 : rotation == Surface.ROTATION_180 ? 180 :
                rotation == Surface.ROTATION_270 ? 270 : 0;
        if (info.facing == Camera.CameraInfo.CAMERA_FACING_FRONT) {
            return (360 - (info.orientation + screenDegrees) % 360) % 360;
        }
        return (360 + info.orientation - screenDegrees) % 360;
    }

    private int dp(int value) {
        return Math.round(getResources().getDisplayMetrics().density * value);
    }

    private final class ScanFrame extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF bounds = new RectF();

        ScanFrame() {
            super(QrScannerActivity.this);
            paint.setColor(0xFF62E6B5);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(3));
        }

        @Override protected void onDraw(Canvas canvas) {
            float edge = Math.min(getWidth(), getHeight()) * 0.69f;
            float left = (getWidth() - edge) / 2;
            float top = (getHeight() - edge) / 2;
            bounds.set(left, top, left + edge, top + edge);
            canvas.drawRoundRect(bounds, dp(12), dp(12), paint);
        }
    }
}

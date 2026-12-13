package ir.nikto.tunnel.pilot;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.util.Locale;
import java.util.regex.Pattern;

final class QrKeyDecoder {
    private static final Pattern KEY = Pattern.compile("[0-9a-fA-F]{64}");

    private QrKeyDecoder() {}

    static String relayKey(String text) {
        if (text == null) return null;
        String key = text.trim();
        return KEY.matcher(key).matches() ? key.toLowerCase(Locale.ROOT) : null;
    }

    static String decode(byte[] luma, int width, int height) {
        if (width < 1 || height < 1 || (long) width * height > luma.length) return null;
        int edge = Math.min(width, height) * 4 / 5;
        if (edge < 20) return null;
        PlanarYUVLuminanceSource region = new PlanarYUVLuminanceSource(
                luma, width, height, (width - edge) / 2, (height - edge) / 2, edge, edge, false);
        QRCodeReader reader = new QRCodeReader();
        try {
            return reader.decode(new BinaryBitmap(new HybridBinarizer(region))).getText();
        } catch (ReaderException ignored) {
            return null;
        }
    }
}

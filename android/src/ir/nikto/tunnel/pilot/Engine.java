package ir.nikto.tunnel.pilot;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import org.json.JSONException;
import org.json.JSONObject;

final class Engine {
    private final File binary;
    private Process process;
    private BufferedReader responses;
    private BufferedWriter commands;
    private boolean stopped;

    Engine(String nativeLibraryDir) {
        binary = new File(nativeLibraryDir, "libnikto.so");
    }

    JSONObject start(String endpoint, String key, String certificate, String mode)
            throws IOException, JSONException {
        synchronized (this) {
            if (stopped) throw new IOException("closed");
            process = new ProcessBuilder(binary.getAbsolutePath(), "app-core").start();
            discardErrors(process.getErrorStream());
            responses = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            commands = new BufferedWriter(new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8));
        }
        return exchange(new JSONObject()
                .put("action", "connect").put("endpoint", endpoint).put("key", key)
                .put("certificate", certificate).put("mode", mode));
    }

    JSONObject open(String url) throws IOException, JSONException {
        return exchange(new JSONObject().put("action", "open").put("url", url));
    }

    // Requests are serialized by the Activity worker. stop() can interrupt a pending read.
    private JSONObject exchange(JSONObject command) throws IOException, JSONException {
        commands.write(command.toString());
        commands.newLine();
        commands.flush();
        String response = responses.readLine();
        if (response == null) throw new IOException("engine exited");
        return new JSONObject(response);
    }

    synchronized void stop() {
        stopped = true;
        if (process != null) {
            process.destroyForcibly();
            process = null;
        }
    }

    private static void discardErrors(InputStream stream) {
        Thread thread = new Thread(() -> {
            try (InputStream source = stream) {
                byte[] buffer = new byte[4096];
                while (source.read(buffer) != -1) {
                    // The core returns user-visible results over the JSON channel.
                }
            } catch (IOException ignored) {
                // The process was closed.
            }
        }, "nikto-core-stderr");
        thread.setDaemon(true);
        thread.start();
    }
}

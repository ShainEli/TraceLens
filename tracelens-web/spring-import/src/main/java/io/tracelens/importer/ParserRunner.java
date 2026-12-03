package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.*;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

final class ParserRunner {
    static final int DEFAULT_TIMEOUT_SECONDS = 3600;

    static class Failure extends IOException {
        Failure(String message) { super(message); }
    }

    static void run(String parser, BatchImportService.Module module, Path source, Path output, ObjectMapper json,
                    BiConsumer<String,Integer> progress) throws Exception {
        run(new ProcessBuilder(parser, module.key, source.toString(), output.toString()),
                module, json, progress, DEFAULT_TIMEOUT_SECONDS);
    }

    static void run(String parser, BatchImportService.Module module, Path source, Path output, ObjectMapper json,
                    BiConsumer<String,Integer> progress, int timeoutSeconds) throws Exception {
        run(parser, module, source, output, json, progress, timeoutSeconds, null);
    }

    static void run(String parser, BatchImportService.Module module, Path source, Path output, ObjectMapper json,
                    BiConsumer<String,Integer> progress, int timeoutSeconds, Path ruleSnapshot) throws Exception {
        Path command = Path.of(parser);
        String executable = command.getParent() == null ? parser : command.toAbsolutePath().toString();
        var process = new ProcessBuilder(executable, module.key, source.toAbsolutePath().toString(),
                output.toAbsolutePath().toString()).directory(output.toAbsolutePath().getParent().toFile());
        if (ruleSnapshot != null) process.command().add(ruleSnapshot.toAbsolutePath().toString());
        run(process, module, json, progress, timeoutSeconds);
    }

    static void run(ProcessBuilder command, BatchImportService.Module module, ObjectMapper json,
                    BiConsumer<String,Integer> progress, int timeoutSeconds) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds);
        var process = command.start();
        var drains = Executors.newFixedThreadPool(2, runnable -> {
            var thread = new Thread(runnable, "tracelens-parser-output");
            thread.setDaemon(true);
            return thread;
        });
        try {
            var stdout = drains.submit(() -> {
                lines(process.getInputStream(), line -> {
                    try {
                        var event = json.readTree(line);
                        if (event != null && event.path("percent").isIntegralNumber()) {
                            progress.accept(event.path("stage").asText(), event.get("percent").intValue());
                        }
                    } catch (com.fasterxml.jackson.core.JsonProcessingException ignored) {
                        // Best-effort progress; the manifest and process exit status are authoritative.
                    }
                });
                return null;
            });
            var stderr = drains.submit(() -> {
                // Evidence can contain arbitrary text. Return only a known diagnostic category.
                String[] category = {"PARSER_ERROR"};
                lines(process.getErrorStream(), line -> {
                    if (line.contains("未找到 " + module.label) || (module == BatchImportService.Module.EDR
                            && line.contains("未找到 .json 或 SQLite .db 数据文件"))) category[0] = module.noSource;
                    else if (line.contains("不支持的文件类型")) category[0] = "UNSUPPORTED_FILE";
                    else if (line.contains("超过") || line.contains("超出")) category[0] = "SIZE_LIMIT";
                    else if (line.contains("解压") || line.contains("archive")) category[0] = "INVALID_ARCHIVE";
                });
                return category[0];
            });
            if (!process.waitFor(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)) {
                throw new Failure("PARSER_TIMEOUT");
            }
            stdout.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            String category = stderr.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            if (process.exitValue() != 0) throw new Failure(category);
        } catch (TimeoutException timeout) {
            throw new Failure("PARSER_TIMEOUT");
        } finally {
            drains.shutdownNow();
            if (process.isAlive()) terminate(process);
        }
    }

    private static void terminate(Process process) {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
        boolean interrupted = false;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        try {
            while (process.isAlive() && System.nanoTime() < deadline) {
                try {
                    process.waitFor(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
                } catch (InterruptedException error) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    // Drain both pipes even when a line exceeds the diagnostic budget.
    static void lines(InputStream stream, Consumer<String> consume) throws IOException {
        try (var input = new BufferedInputStream(stream)) {
            var line = new ByteArrayOutputStream();
            boolean truncated = false;
            int b;
            while ((b = input.read()) >= 0) {
                if (b == '\n') {
                    if (!truncated) consume.accept(line.toString(StandardCharsets.UTF_8));
                    line.reset();
                    truncated = false;
                } else if (line.size() < 4096) line.write(b);
                else truncated = true;
            }
            if (!truncated && line.size() > 0) consume.accept(line.toString(StandardCharsets.UTF_8));
        }
    }
}

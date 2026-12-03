package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class ParserRunnerTimeoutTest {
    @TempDir Path directory;

    @Test void timeoutTerminatesParser() {
        assertTimeout(Duration.ofSeconds(8), () -> {
            var failure = assertThrows(ParserRunner.Failure.class, () -> run(2));
            assertEquals("PARSER_TIMEOUT", failure.getMessage());
            assertFalse(isChildAlive());
        });
    }

    @Test void interruptionTerminatesParser() throws Exception {
        var failure = new AtomicReference<Exception>();
        var worker = new Thread(() -> {
            try {
                run(30);
            } catch (Exception error) {
                failure.set(error);
            }
        });
        worker.start();
        try {
            assertTimeoutPreemptively(Duration.ofSeconds(8), () -> {
                while (!Files.isRegularFile(directory.resolve("pid"))) Thread.sleep(20);
            });
        } finally {
            worker.interrupt();
            worker.join(4000);
        }
        assertFalse(worker.isAlive());
        assertInstanceOf(InterruptedException.class, failure.get());
        assertFalse(isChildAlive());
    }

    private void run(int timeoutSeconds) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = Path.of(ParserRunnerTimeoutTest.class.getProtectionDomain().getCodeSource().getLocation()
                .toURI()).toString();
        var command = new ProcessBuilder(java, "-cp", classpath, ParserRunnerTimeoutTest.class.getName())
                .directory(directory.toFile());
        ParserRunner.run(command, BatchImportService.Module.WINDOWS, new ObjectMapper(), (stage, progress) -> {},
                timeoutSeconds);
    }

    private boolean isChildAlive() throws Exception {
        return ProcessHandle.of(Long.parseLong(Files.readString(directory.resolve("pid"))))
                .map(ProcessHandle::isAlive).orElse(false);
    }

    public static void main(String[] args) throws Exception {
        Files.writeString(Path.of("pid"), Long.toString(ProcessHandle.current().pid()));
        Thread.sleep(120_000);
    }
}

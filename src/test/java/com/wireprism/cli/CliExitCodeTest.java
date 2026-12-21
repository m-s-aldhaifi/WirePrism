package com.wireprism.cli;

import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.ModuleRegistry;
import com.wireprism.modules.VulnerabilityModule;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliExitCodeTest {

    private static int exec(StringWriter stdout, StringWriter stderr, String... args) {
        CommandLine cmd = new CommandLine(new WirePrismCli());
        cmd.setOut(new PrintWriter(stdout));
        cmd.setErr(new PrintWriter(stderr));
        return cmd.execute(args);
    }

    @Test
    void listModulesReturnsZeroAndDocumentsPassiveScope() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int code = exec(out, err, "--list-modules");
        assertEquals(0, code);
        String text = out.toString();
        assertTrue(text.contains("sqli-passive"));
        assertTrue(text.contains("xss-defense"));
        assertTrue(text.toUpperCase().contains("PASSIVE ONLY"));
    }

    @Test
    void missingAllowHostAndUnreachableTargetReturnExitCodeOne(@TempDir Path tempDir) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int missingAllow = exec(out, err, "--target", "http://127.0.0.1:8080/", "--out", tempDir.toString());
        assertEquals(1, missingAllow);

        int privateBlocked = exec(out, err,
                "--target", "http://127.0.0.1:8080/",
                "--allow-host", "127.0.0.1",
                "--out", tempDir.toString());
        assertEquals(1, privateBlocked);

        int unreachable = exec(out, err,
                "--target", "http://127.0.0.1:1/unreachable",
                "--allow-host", "127.0.0.1",
                "--allow-private-ips",
                "--timeout-sec", "2",
                "--out", tempDir.toString());
        assertEquals(1, unreachable);
    }

    @Test
    void cleanReturnsZeroFindingsMeetThresholdReturnsTwoAndFailOnNoneReturnsZero(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start(java.net.InetAddress.getByName("127.0.0.1"), 0);
            String baseUrl = "http://127.0.0.1:" + server.getPort();
            // Clean response for exit 0
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'")
                    .setHeader("X-Content-Type-Options", "nosniff")
                    .setHeader("Referrer-Policy", "strict-origin-when-cross-origin")
                    .setHeader("Permissions-Policy", "geolocation=()"));
            // Misconfigured response for exit 2
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html")
                    .setBody("java.sql.SQLException: error"));
            // Same misconfigured response with --fail-on none -> exit 0
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html")
                    .setBody("java.sql.SQLException: error"));

            StringWriter out = new StringWriter();
            StringWriter err = new StringWriter();
            assertEquals(0, exec(out, err,
                    "--target", baseUrl + "/clean",
                    "--allow-host", "127.0.0.1",
                    "--allow-private-ips",
                    "--format", "json",
                    "--out", tempDir.toString(),
                    "--fail-on", "low"));

            assertEquals(2, exec(out, err,
                    "--target", baseUrl + "/bad",
                    "--allow-host", "127.0.0.1",
                    "--allow-private-ips",
                    "--format", "json",
                    "--out", tempDir.toString(),
                    "--fail-on", "medium"));

            assertEquals(0, exec(out, err,
                    "--target", baseUrl + "/bad2",
                    "--allow-host", "127.0.0.1",
                    "--allow-private-ips",
                    "--format", "json",
                    "--out", tempDir.toString(),
                    "--fail-on", "none"));
        }
    }

    @Test
    void printsModuleWarningDetailsAndHandlesPartialFailurePrecedence(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start(java.net.InetAddress.getByName("127.0.0.1"), 0);
            String baseUrl = "http://127.0.0.1:" + server.getPort();
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; frame-ancestors 'none'")
                    .setHeader("X-Content-Type-Options", "nosniff"));
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html")
                    .setBody("java.sql.SQLException: boom"));

            VulnerabilityModule throwing = new VulnerabilityModule() {
                @Override
                public String id() {
                    return "throwing";
                }

                @Override
                public String name() {
                    return "Throwing";
                }

                @Override
                public String description() {
                    return "Test";
                }

                @Override
                public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
                    throw new IllegalStateException("module-boom-detail");
                }
            };
            StringWriter out = new StringWriter();
            StringWriter err = new StringWriter();
            CommandLine cmd = new CommandLine(new WirePrismCli(new ModuleRegistry(List.of(throwing))));
            cmd.setOut(new PrintWriter(out));
            cmd.setErr(new PrintWriter(err));
            int code = cmd.execute(
                    "--target", baseUrl + "/ok",
                    "--target", "http://127.0.0.1:1/unreachable",
                    "--allow-host", "127.0.0.1",
                    "--allow-private-ips",
                    "--timeout-sec", "2",
                    "--format", "json",
                    "--out", tempDir.toString(),
                    "--fail-on", "high");
            assertEquals(0, code);
            assertTrue(out.toString().contains("Module Warning: [throwing]"));
            assertTrue(out.toString().contains("module-boom-detail"));

            // Partial failure + threshold-matching finding -> exit 2.
            int code2 = exec(out, err,
                    "--target", baseUrl + "/bad",
                    "--target", "http://127.0.0.1:1/unreachable",
                    "--allow-host", "127.0.0.1",
                    "--allow-private-ips",
                    "--timeout-sec", "2",
                    "--format", "json",
                    "--out", tempDir.toString(),
                    "--fail-on", "medium");
            assertEquals(2, code2);
        }
    }

    @Test
    void rejectsOutOfRangeNumericFlagsWithoutCreatingOutDirAndRejectsDuplicateHeaders(@TempDir Path tempDir) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();

        Path noDir1 = tempDir.resolve("no-dir-threads");
        assertEquals(1, exec(out, err,
                "--target", "http://127.0.0.1:8080/",
                "--allow-host", "127.0.0.1",
                "--threads", "0",
                "--out", noDir1.toString()));
        assertTrue(java.nio.file.Files.notExists(noDir1), "--threads 0 must not create --out");

        Path noDir2 = tempDir.resolve("no-dir-body");
        assertEquals(1, exec(out, err,
                "--target", "http://127.0.0.1:8080/",
                "--allow-host", "127.0.0.1",
                "--max-body-kb", "10",
                "--out", noDir2.toString()));
        assertTrue(java.nio.file.Files.notExists(noDir2), "--max-body-kb 10 must not create --out");

        Path noDir3 = tempDir.resolve("no-dir-hdr");
        assertEquals(1, exec(out, err,
                "--target", "http://127.0.0.1:8080/",
                "--allow-host", "127.0.0.1",
                "--header", "X-Dup: a",
                "--header", "x-dup: b",
                "--out", noDir3.toString()));
        assertTrue(java.nio.file.Files.notExists(noDir3), "duplicate case-variant header must fail before creating --out");
        assertTrue(err.toString().toLowerCase().contains("duplicate"));
    }

    @Test
    void printsActionablePermissionErrorForNonWritableOutputDir(@TempDir Path tempDir) throws Exception {
        Path readOnlyOut = tempDir.resolve("ro-out");
        Files.createDirectories(readOnlyOut);
        Set<PosixFilePermission> origPerms;
        try {
            origPerms = Files.getPosixFilePermissions(readOnlyOut);
            Files.setPosixFilePermissions(readOnlyOut, PosixFilePermissions.fromString("r-xr-xr-x"));
        } catch (UnsupportedOperationException ex) {
            Assumptions.assumeTrue(false, "Filesystem does not support POSIX permissions");
            return;
        }
        try {
            // Skip when running as root (UID 0) or on mounts that bypass read-only directory bits.
            boolean writable = false;
            try {
                Path probe = Files.createTempFile(readOnlyOut, ".probe-", ".tmp");
                Files.deleteIfExists(probe);
                writable = true;
            } catch (java.nio.file.AccessDeniedException ignored) {
                writable = false;
            }
            Assumptions.assumeFalse(writable, "Directory remained writable (likely running as root UID 0)");

            try (MockWebServer server = new MockWebServer()) {
                server.start(java.net.InetAddress.getByName("127.0.0.1"), 0);
                server.enqueue(new MockResponse()
                        .setResponseCode(200)
                        .setHeader("Content-Type", "text/html; charset=UTF-8")
                        .setBody("<!doctype html><html><body>ok</body></html>"));

                StringWriter out = new StringWriter();
                StringWriter err = new StringWriter();
                int exit = exec(out, err,
                        "scan", "http://127.0.0.1:" + server.getPort() + "/",
                        "--local",
                        "--format", "json",
                        "--out", readOnlyOut.toString(),
                        "--fail-on", "none");
                assertEquals(1, exit);
                String errText = err.toString();
                assertTrue(errText.contains("Permission denied writing reports to '" + readOnlyOut.toRealPath() + "'"),
                        "Unexpected error output: " + errText);
                assertTrue(errText.contains("--userns=keep-id:uid=10001,gid=10001"),
                        "Expected Podman userns hint: " + errText);
                assertTrue(errText.contains(":Z"), "Expected SELinux :Z hint: " + errText);
                assertFalse(errText.contains(".tmp"), "Temp filename must not leak in error: " + errText);
                assertFalse(errText.contains("Unexpected failure"), "Should not fall through to generic error: " + errText);
            }
        } finally {
            Files.setPosixFilePermissions(readOnlyOut, origPerms);
        }
    }
}

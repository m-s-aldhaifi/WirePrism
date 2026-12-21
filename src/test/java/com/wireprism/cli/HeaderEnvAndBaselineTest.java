package com.wireprism.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wireprism.config.ConfigLoader;
import com.wireprism.modules.ModuleRegistry;
import com.wireprism.report.BaselineLoader;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.RandomAccessFile;
import java.io.StringWriter;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HeaderEnvAndBaselineTest {

    private static int exec(
            Function<String, String> envLookup,
            StringWriter stdout,
            StringWriter stderr,
            String... args
    ) {
        CommandLine cmd = new CommandLine(new WirePrismCli(new ModuleRegistry(), envLookup));
        cmd.setOut(new PrintWriter(stdout));
        cmd.setErr(new PrintWriter(stderr));
        return cmd.execute(args);
    }

    @Test
    void headerEnvInjectsValidHeaderRejectsInvalidWithoutLeakingAndStripsOnCrossOriginRedirect(@TempDir Path tempDir) throws Exception {
        String secret = "ENV_SUPER_SECRET_TOKEN_XYZ789";
        String crlfSecret = "BAD\r\nInjected: EVIL_VALUE_999";
        Map<String, String> env = Map.of(
                "WP_AUTH_TOKEN", "Bearer " + secret,
                "WP_CRLF_TOKEN", crlfSecret,
                "WP_EMPTY", "",
                "WP_NON_ASCII", "caf\u00e9"
        );

        try (MockWebServer primary = new MockWebServer();
             MockWebServer other = new MockWebServer()) {
            primary.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    if ("/ok".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body>ok</body></html>");
                    }
                    if ("/redir".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(302)
                                .setHeader("Location", "http://127.0.0.1:" + other.getPort() + "/dest");
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            other.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("<html><body>dest</body></html>"));
            primary.start(InetAddress.getByName("127.0.0.1"), 0);
            other.start(InetAddress.getByName("127.0.0.1"), 0);

            String okUrl = "http://127.0.0.1:" + primary.getPort() + "/ok";
            Path outDir = tempDir.resolve("ok-out");
            StringWriter out = new StringWriter();
            StringWriter err = new StringWriter();
            int rc = exec(env::get, out, err,
                    "scan", okUrl, "--local", "--verbose",
                    "--header-env", "Authorization=WP_AUTH_TOKEN",
                    "-f", "html,pdf,json,sarif",
                    "-o", outDir.toString(),
                    "--fail-on", "none");
            assertEquals(0, rc, "stderr=" + err);
            RecordedRequest req = primary.takeRequest();
            assertEquals("Bearer " + secret, req.getHeader("Authorization"));

            // Secret must NEVER appear in console output or any report format.
            assertFalse(out.toString().contains(secret));
            assertFalse(err.toString().contains(secret));
            for (String fn : new String[]{"wireprism-report.html", "wireprism-report.json", "wireprism-report.sarif"}) {
                assertFalse(Files.readString(outDir.resolve(fn)).contains(secret), fn);
            }
            byte[] pdfBytes = Files.readAllBytes(outDir.resolve("wireprism-report.pdf"));
            assertFalse(new String(pdfBytes, java.nio.charset.StandardCharsets.ISO_8859_1).contains(secret));

            // Cross-origin/port redirect strips sensitive --header-env header.
            String redirUrl = "http://127.0.0.1:" + primary.getPort() + "/redir";
            int redirRc = exec(env::get, new StringWriter(), new StringWriter(),
                    "scan", redirUrl, "--local",
                    "--allow-host", "127.0.0.1:" + primary.getPort() + ",127.0.0.1:" + other.getPort(),
                    "--header-env", "Authorization=WP_AUTH_TOKEN",
                    "-f", "json", "-o", tempDir.resolve("redir-out").toString(), "--fail-on", "none");
            assertEquals(0, redirRc);
            RecordedRequest hop1 = primary.takeRequest();
            assertEquals("Bearer " + secret, hop1.getHeader("Authorization"));
            RecordedRequest hop2 = other.takeRequest();
            assertEquals(null, hop2.getHeader("Authorization"),
                    "Cross-port redirect must strip sensitive Authorization header from --header-env");

            // Missing, empty, CRLF, non-ASCII, restricted, invalid env name, and case-dup rejected (exit 1) with NO value echo.
            for (String[] badArgs : new String[][]{
                    {"--header-env", "Authorization=WP_MISSING"},
                    {"--header-env", "Authorization=WP_EMPTY"},
                    {"--header-env", "Authorization=WP_CRLF_TOKEN"},
                    {"--header-env", "Authorization=WP_NON_ASCII"},
                    {"--header-env", "Host=WP_AUTH_TOKEN"},
                    {"--header-env", "Accept-Encoding=WP_AUTH_TOKEN"},
                    {"--header-env", "X-Test=1invalid-name"},
                    {"-H", "authorization: inline", "--header-env", "Authorization=WP_AUTH_TOKEN"}
            }) {
                StringWriter badOut = new StringWriter();
                StringWriter badErr = new StringWriter();
                String[] full = new String[badArgs.length + 7];
                full[0] = "scan";
                full[1] = okUrl;
                full[2] = "--local";
                full[3] = "-f";
                full[4] = "json";
                full[5] = "-o";
                full[6] = tempDir.resolve("never-created").toString();
                System.arraycopy(badArgs, 0, full, 7, badArgs.length);
                assertEquals(1, exec(env::get, badOut, badErr, full), "Expected exit 1 for " + String.join(" ", badArgs));
                assertFalse(badErr.toString().contains(secret), "Error must never echo secret");
                assertFalse(badErr.toString().contains("EVIL_VALUE_999"), "Error must never echo CRLF secret");
            }

            // YAML headerEnv parses and rejects duplicate across headers/headerEnv.
            ConfigLoader.LoadedConfig cfg = ConfigLoader.parseYaml("""
                    targets: [https://example.com/]
                    headerEnv:
                      Authorization: WP_AUTH_TOKEN
                    """);
            assertEquals("WP_AUTH_TOKEN", cfg.headerEnv().get("Authorization"));
            assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                    headers:
                      authorization: "Bearer inline"
                    headerEnv:
                      Authorization: WP_AUTH_TOKEN
                    """));
        }
    }

    @Test
    void baselineDiffGatesOnlyNewFindingsCountsResolvedEmitsSarifBaselineStateAndRejectsBadFiles(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    if ("/step1".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html")
                                .setBody("<html><body>java.sql.SQLException: one</body></html>");
                    }
                    if ("/step3".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html")
                                .setBody("<html><body>java.sql.SQLException: one; ORA-01756: two</body></html>");
                    }
                    if ("/resolved".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                                .setHeader("X-Content-Type-Options", "nosniff")
                                .setBody("<html><body>clean</body></html>");
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            server.start(InetAddress.getByName("127.0.0.1"), 0);
            String step1Url = "http://127.0.0.1:" + server.getPort() + "/step1";
            String step3Url = "http://127.0.0.1:" + server.getPort() + "/step3";
            String resolvedUrl = "http://127.0.0.1:" + server.getPort() + "/resolved";

            // 1. Initial baseline scan -> exit 2 (MEDIUM findings).
            Path dir1 = tempDir.resolve("run1");
            assertEquals(2, exec(System::getenv, new StringWriter(), new StringWriter(),
                    "scan", step1Url, "--local", "-f", "json", "-o", dir1.toString(), "--fail-on", "medium"));
            Path baselineFile = dir1.resolve("wireprism-report.json");

            // 2. Identical re-scan with --baseline -> exit 0 (all EXISTING).
            Path dir2 = tempDir.resolve("run2");
            StringWriter out2 = new StringWriter();
            assertEquals(0, exec(System::getenv, out2, new StringWriter(),
                    "scan", step1Url, "--local", "--baseline", baselineFile.toString(),
                    "-f", "html,pdf,json,sarif", "-o", dir2.toString(), "--fail-on", "medium"));
            assertTrue(out2.toString().contains("Baseline:"));
            assertTrue(out2.toString().contains("new=0"));
            ObjectMapper mapper = new ObjectMapper();
            JsonNode j2 = mapper.readTree(dir2.resolve("wireprism-report.json").toFile());
            assertEquals(0, j2.get("baselineDiff").get("newCount").asInt());
            assertTrue(j2.get("baselineDiff").get("existingCount").asInt() >= 1);
            assertEquals(0, j2.get("baselineDiff").get("resolvedCount").asInt());
            assertEquals("wireprism-report.json", j2.get("baselineDiff").get("baselinePath").asText());
            JsonNode s2 = mapper.readTree(dir2.resolve("wireprism-report.sarif").toFile());
            s2.get("runs").get(0).get("results").forEach(r ->
                    assertEquals("unchanged", r.get("baselineState").asText()));
            assertTrue(Files.readString(dir2.resolve("wireprism-report.html")).contains("Baseline Comparison"));

            // 3. New finding appears (different URL/new ORA-01756) -> exit 2 and SARIF baselineState="new".
            Path dir3 = tempDir.resolve("run3");
            assertEquals(2, exec(System::getenv, new StringWriter(), new StringWriter(),
                    "scan", step3Url, "--local", "--baseline", baselineFile.toString(),
                    "-f", "json,sarif", "-o", dir3.toString(), "--fail-on", "medium"));
            JsonNode j3 = mapper.readTree(dir3.resolve("wireprism-report.json").toFile());
            assertTrue(j3.get("baselineDiff").get("newCount").asInt() >= 1);
            assertTrue(j3.get("baselineDiff").get("resolvedCount").asInt() >= 1);
            assertTrue(j3.get("baselineDiff").get("targetSetChanged").asBoolean());
            JsonNode s3 = mapper.readTree(dir3.resolve("wireprism-report.sarif").toFile());
            boolean sawNew = false;
            for (JsonNode r : s3.get("runs").get(0).get("results")) {
                if ("new".equals(r.get("baselineState").asText())) {
                    sawNew = true;
                }
            }
            assertTrue(sawNew, "Expected SARIF baselineState='new' for new findings");

            // 4. Resolved findings counted cleanly on clean response.
            Path dir4 = tempDir.resolve("run4");
            assertEquals(0, exec(System::getenv, new StringWriter(), new StringWriter(),
                    "scan", resolvedUrl, "--local", "--baseline", baselineFile.toString(),
                    "-f", "json", "-o", dir4.toString(), "--fail-on", "high"));
            JsonNode j4 = mapper.readTree(dir4.resolve("wireprism-report.json").toFile());
            assertTrue(j4.get("baselineDiff").get("resolvedCount").asInt() >= 1);

            // 5. Reject malformed JSON, non-WirePrism JSON, symlink, and >16 MiB baseline file.
            Path malformed = tempDir.resolve("bad.json");
            Files.writeString(malformed, "{not-json");
            assertThrows(IllegalArgumentException.class, () -> BaselineLoader.load(malformed));

            Path foreignJson = tempDir.resolve("foreign.json");
            Files.writeString(foreignJson, "{\"toolName\":\"Other\",\"findings\":[]}");
            assertThrows(IllegalArgumentException.class, () -> BaselineLoader.load(foreignJson));

            Path link = tempDir.resolve("baseline-link.json");
            try {
                Files.createSymbolicLink(link, baselineFile);
                assertThrows(IllegalArgumentException.class, () -> BaselineLoader.load(link));
            } catch (UnsupportedOperationException ignored) {
                // Skip symlink check only if OS forbids symlinks.
            }

            Path oversized = tempDir.resolve("huge-baseline.json");
            try (RandomAccessFile raf = new RandomAccessFile(oversized.toFile(), "rw")) {
                raf.setLength(BaselineLoader.MAX_BASELINE_BYTES + 1024L);
            }
            assertThrows(IllegalArgumentException.class, () -> BaselineLoader.load(oversized));
        }
    }
}

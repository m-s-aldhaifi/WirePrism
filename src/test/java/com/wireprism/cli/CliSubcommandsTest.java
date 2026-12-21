package com.wireprism.cli;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliSubcommandsTest {

    private static int exec(StringWriter stdout, StringWriter stderr, String... args) {
        CommandLine cmd = new CommandLine(new WirePrismCli());
        cmd.setOut(new PrintWriter(stdout));
        cmd.setErr(new PrintWriter(stderr));
        return cmd.execute(args);
    }

    @Test
    void zeroArgPrintsQuickStartModulesAndCompletionWork() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        assertEquals(0, exec(out, err));
        String qs = out.toString();
        assertTrue(qs.contains("wireprism scan"));
        assertTrue(qs.contains("--crawl"));
        assertTrue(qs.contains("wireprism init"));
        assertTrue(qs.contains("wireprism ui"));
        assertTrue(qs.contains("wireprism modules"));
        assertTrue(qs.contains("wireprism completion"));
        assertTrue(qs.contains("man wireprism"));

        StringWriter rootHelp = new StringWriter();
        assertEquals(0, exec(rootHelp, err, "--help"));
        for (String heading : new String[]{"Target & Scope:", "Crawling:", "Output & Reports:",
                "Network & Limits:", "Security Gates & Config:", "Display:", "Examples:", "Exit Status:"}) {
            assertTrue(rootHelp.toString().contains(heading), "Missing section in --help: " + heading);
        }

        StringWriter scanHelp = new StringWriter();
        assertEquals(0, exec(scanHelp, err, "scan", "--help"));
        for (String heading : new String[]{"Target & Scope:", "Crawling:", "Output & Reports:",
                "Network & Limits:", "Security Gates & Config:", "Display:", "Examples:", "Exit Status:"}) {
            assertTrue(scanHelp.toString().contains(heading), "Missing section in scan --help: " + heading);
        }

        StringWriter modOut = new StringWriter();
        assertEquals(0, exec(modOut, err, "modules"));
        assertTrue(modOut.toString().contains("sqli-passive"));
        assertTrue(modOut.toString().contains("xss-defense"));

        StringWriter bashOut = new StringWriter();
        assertEquals(0, exec(bashOut, err, "completion", "bash"));
        assertTrue(bashOut.toString().contains("_complete_wireprism"));

        StringWriter zshOut = new StringWriter();
        assertEquals(0, exec(zshOut, err, "completion", "zsh"));
        assertTrue(zshOut.toString().contains("bashcompinit"));

        assertEquals(1, exec(new StringWriter(), err, "completion", "fish"));
    }

    @Test
    void scanAutoPinsExactHostBlocksCrossHostRedirectAndTargetsFileFailsClosed(@TempDir Path tempDir) throws Exception {
        try (MockWebServer primary = new MockWebServer();
             MockWebServer other = new MockWebServer()) {
            primary.start(InetAddress.getByName("127.0.0.1"), 0);
            other.start(InetAddress.getByName("127.0.0.1"), 0);

            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "http://127.0.0.1:" + other.getPort() + "/escape"));

            StringWriter out = new StringWriter();
            StringWriter err = new StringWriter();
            String targetUrl = "http://127.0.0.1:" + primary.getPort() + "/";
            int rc = exec(out, err, "scan", targetUrl, "--local", "-o", tempDir.toString(), "-f", "json");
            assertEquals(1, rc, "Cross-host redirect must be blocked by auto-pinned exact host:port");
            assertTrue(out.toString().contains("Scope pinned to: 127.0.0.1:" + primary.getPort()));
            assertTrue(out.toString().contains("external redirects disabled"));
            assertEquals(0, other.getRequestCount(), "Secondary port must never receive a request");

            // --targets-file without explicit --allow-host must still fail closed.
            Path file = tempDir.resolve("targets.txt");
            Files.writeString(file, targetUrl + "\n");
            assertEquals(1, exec(new StringWriter(), new StringWriter(),
                    "scan", "--targets-file", file.toString(), "--local", "-o", tempDir.toString()));

            // --include-www never appends www. to IP addresses.
            primary.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("<html></html>"));
            StringWriter ipOut = new StringWriter();
            exec(ipOut, new StringWriter(), "scan", targetUrl, "--local", "--include-www",
                    "-f", "json", "-o", tempDir.toString(), "--fail-on", "none");
            assertFalse(ipOut.toString().contains("www.127.0.0.1"));
        }
    }

    @Test
    void initRefusesOverwriteWithoutForceAndCliOverridesYamlPrecedence(@TempDir Path tempDir) throws Exception {
        Path cfg = tempDir.resolve("wireprism.yaml");
        assertEquals(0, exec(new StringWriter(), new StringWriter(), "init", cfg.toString()));
        assertTrue(Files.exists(cfg));
        assertEquals(1, exec(new StringWriter(), new StringWriter(), "init", cfg.toString()),
                "init must refuse overwrite without --force");
        assertEquals(0, exec(new StringWriter(), new StringWriter(), "init", cfg.toString(), "--force"));

        // Verify symlink refusal even with --force.
        Path realFile = tempDir.resolve("real.yaml");
        Files.writeString(realFile, "keep");
        Path link = tempDir.resolve("link.yaml");
        try {
            Files.createSymbolicLink(link, realFile);
            assertEquals(1, exec(new StringWriter(), new StringWriter(), "init", link.toString(), "--force"));
            assertEquals("keep", Files.readString(realFile));
        } catch (UnsupportedOperationException ignored) {
            // Skip only if OS forbids symlinks.
        }

        // CLI --fail-on none overrides YAML failOn: low; CLI --out overrides YAML out.
        try (MockWebServer server = new MockWebServer()) {
            server.start(InetAddress.getByName("127.0.0.1"), 0);
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html")
                    .setBody("<html><body>java.sql.SQLException: x</body></html>"));
            Path yamlOut = tempDir.resolve("yaml-out");
            Path cliOut = tempDir.resolve("cli-out");
            Path runCfg = tempDir.resolve("run.yaml");
            Files.writeString(runCfg, String.format("""
                    targets:
                      - http://127.0.0.1:%d/
                    allowHosts:
                      - 127.0.0.1:%d
                    allowPrivateIps: true
                    formats: [json]
                    out: %s
                    failOn: low
                    """, server.getPort(), server.getPort(), yamlOut));

            int rc = exec(new StringWriter(), new StringWriter(),
                    "scan", "-c", runCfg.toString(), "--fail-on", "none", "-o", cliOut.toString());
            assertEquals(0, rc, "CLI --fail-on none must override YAML failOn: low");
            assertTrue(Files.exists(cliOut.resolve("wireprism-report.json")));
            assertFalse(Files.exists(yamlOut.resolve("wireprism-report.json")));

            // -H alias works identically to --header, and --verbose prints Skip Scope sample on crawl.
            server.enqueue(new MockResponse()
                    .setResponseCode(404)); // robots.txt
            server.enqueue(new MockResponse()
                    .setResponseCode(404)); // sitemap.xml
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("<html><body><a href=\"https://external.example/x?token=SECRET\">Out</a></body></html>"));
            StringWriter verbOut = new StringWriter();
            int vrc = exec(verbOut, new StringWriter(),
                    "scan", "http://127.0.0.1:" + server.getPort() + "/",
                    "--local", "--crawl", "--verbose", "-H", "X-Test: 1",
                    "-f", "json", "-o", cliOut.toString(), "--fail-on", "none");
            assertEquals(0, vrc);
            assertTrue(verbOut.toString().contains("Skip Scope:"),
                    "Expected verbose skip-scope sample output, got: " + verbOut);
            assertTrue(verbOut.toString().contains("https://external.example/x"));
            assertFalse(verbOut.toString().contains("SECRET"));
        }
    }
}

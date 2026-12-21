package com.wireprism.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigLoaderTest {

    @Test
    void parsesValidStarterAndFullYamlConfig(@TempDir Path tempDir) throws Exception {
        ConfigLoader.LoadedConfig starter = ConfigLoader.parseYaml(ConfigLoader.starterYaml());
        assertEquals("https://example.com/", starter.targets().getFirst());
        assertEquals("example.com", starter.allowHosts().getFirst());
        assertFalse(starter.crawl().enabled());
        assertEquals(25, starter.crawl().maxPages());
        assertTrue(starter.crawl().respectRobots());

        Path custom = tempDir.resolve("wireprism.yaml");
        Files.writeString(custom, """
                targets:
                  - https://app.example.com/
                allowHosts:
                  - app.example.com
                allowPrivateIps: false
                includeWww: true
                method: GET
                headers:
                  X-Audit-Run: nightly
                modules: [headers, cookies]
                crawl:
                  enabled: true
                  maxPages: 12
                  maxDepth: 1
                  timeoutSec: 30
                  respectRobots: false
                threads: 2
                rateLimitMs: 250
                formats: [html, json, sarif]
                failOn: medium
                """);
        ConfigLoader.LoadedConfig loaded = ConfigLoader.load(custom);
        assertTrue(loaded.includeWww());
        assertTrue(loaded.crawl().enabled());
        assertEquals(12, loaded.crawl().maxPages());
        assertFalse(loaded.crawl().respectRobots());
        assertEquals("headers,cookies", loaded.modulesSpec());
        assertEquals("html,json,sarif", loaded.formatsSpec());
        assertEquals(250L, loaded.rateLimitMs());
    }

    @Test
    void rejectsUnknownDuplicateAliasBombOversizedAndInvalidHeaders(@TempDir Path tempDir) throws Exception {
        // Unknown key
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                targets: [https://example.com/]
                unknownOption: true
                """));

        // Duplicate key
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                threads: 2
                threads: 4
                """));

        // Alias / billion-laughs collection bomb (exceeds maxAliasesForCollections=10)
        String bomb = """
                targets: &a [https://example.com/]
                allowHosts:
                  - *a
                headers:
                  h1: &b [x, y]
                  h2: *b
                  h3: *b
                  h4: *b
                  h5: *b
                  h6: *b
                  h7: *b
                  h8: *b
                  h9: *b
                  h10: *b
                  h11: *b
                  h12: *b
                """;
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml(bomb));

        // Custom Java class tag blocked
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                targets: !!java.lang.Object {}
                """));

        // > 64 KiB file rejected
        Path oversized = tempDir.resolve("huge.yaml");
        Files.writeString(oversized, "targets:\n  - https://example.com/\n# " + "a".repeat(ConfigLoader.MAX_CONFIG_BYTES + 10));
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.load(oversized));

        // CRLF, non-ASCII, and case-insensitive duplicate headers rejected without echoing secret values
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                headers:
                  X-Bad: "val\\r\\nInjected: 1"
                """));
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                headers:
                  X-Uni: "café"
                """));
        IllegalArgumentException dupHdr = assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                headers:
                  Authorization: "Bearer SECRET_TOKEN_SHOULD_NOT_ECHO"
                  authorization: "Bearer OTHER_SECRET_TOKEN"
                """));
        assertFalse(dupHdr.getMessage().contains("SECRET_TOKEN_SHOULD_NOT_ECHO"));
        assertFalse(dupHdr.getMessage().contains("OTHER_SECRET_TOKEN"));

        // Nested duplicate keys inside crawl: and headers: rejected.
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                crawl:
                  maxPages: 10
                  maxPages: 20
                """));
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("""
                headers:
                  X-A: "1"
                  X-A: "2"
                """));

        // Float-to-int coercion rejected (WP-V11-004).
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("threads: 4.9\n"));
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml("crawl:\n  maxPages: 10.5\n"));

        // Excessive nesting depth (> 10) rejected (WP-V11-004).
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml(
                "targets: " + "[".repeat(12) + "\"x\"" + "]".repeat(12) + "\n"));

        // Excessive tree node count (> 500 nodes) rejected defensively (WP-V11-004).
        StringBuilder manyNodes = new StringBuilder("targets: [");
        for (int i = 0; i < 520; i++) {
            if (i > 0) {
                manyNodes.append(",");
            }
            manyNodes.append("\"x\"");
        }
        manyNodes.append("]\n");
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.parseYaml(manyNodes.toString()));

        // Verify <= 10 aliases are still bounded (do not trigger unbounded expansion).
        StringBuilder wideList = new StringBuilder("[");
        for (int i = 0; i < 120; i++) {
            if (i > 0) {
                wideList.append(",");
            }
            wideList.append("\"x\"");
        }
        wideList.append("]");
        String boundedAliases = "targets: &a " + wideList + "\n"
                + "allowHosts: [*a, *a, *a, *a, *a]\n";
        // Must either reject cleanly or stay strictly bounded without throwing OOM/StackOverflow.
        try {
            ConfigLoader.LoadedConfig bounded = ConfigLoader.parseYaml(boundedAliases);
            assertTrue(bounded.allowHosts().size() <= 10);
        } catch (IllegalArgumentException expected) {
            // Rejection is also acceptable.
        }

        // Invalid UTF-8 rejected strictly (WP-V11-004).
        Path badUtf8 = tempDir.resolve("bad-utf8.yaml");
        Files.write(badUtf8, new byte[]{(byte) 0xFF, (byte) 0xFE, (byte) 0xFD});
        assertThrows(IllegalArgumentException.class, () -> ConfigLoader.load(badUtf8));
    }
}

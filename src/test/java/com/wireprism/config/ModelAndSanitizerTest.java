package com.wireprism.config;

import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpRequest;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.ReportFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ModelAndSanitizerTest {

    @Test
    void modelsAreImmutableAndHeadersCaseInsensitive() {
        Map<String, String> reqHeaders = new HashMap<>();
        reqHeaders.put("X-Test", "1");
        HttpRequest req = new HttpRequest(HttpMethod.GET, URI.create("https://example.com/"), reqHeaders);
        reqHeaders.put("X-Mutated", "2");
        assertEquals(1, req.headers().size());
        assertThrows(UnsupportedOperationException.class, () -> req.headers().put("A", "B"));

        List<String> values = new ArrayList<>(List.of("nosniff"));
        Map<String, List<String>> respHeaders = new HashMap<>();
        respHeaders.put("X-Content-Type-Options", values);
        HttpResponse resp = new HttpResponse(
                URI.create("https://example.com/"), 200, respHeaders, "ok", false, 12, List.of());
        values.add("mutated");
        assertEquals(List.of("nosniff"), resp.headers("x-content-type-options"));
        assertEquals("nosniff", resp.firstHeader("X-CONTENT-TYPE-OPTIONS").orElseThrow());
        assertThrows(UnsupportedOperationException.class, () -> resp.headers("x-content-type-options").add("bad"));
    }

    @Test
    void rejectsInvalidSchemesAndUserinfo() {
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("file:///etc/passwd"));
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("ftp://example.com/a"));
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("javascript:alert(1)"));
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("https://user:pass@example.com/"));
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("https://evil.com@example.com/"));
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("https://example.com/a\r\nb"));
        assertThrows(ScopeViolationException.class, () -> ScopeValidator.normalizeAndValidateUri("https://example.com\\@evil.com"));
        assertThrows(IllegalArgumentException.class, () -> HttpMethod.parse("POST"));
        assertThrows(IllegalArgumentException.class, () -> HttpMethod.parse("DELETE"));
    }

    @Test
    void validatesCustomHeadersAndRejectsRestrictedOrCrlf() {
        Map.Entry<String, String> ok = Sanitizer.validateCustomHeader("X-Audit-Run: ci-42");
        assertEquals("X-Audit-Run", ok.getKey());
        assertEquals("ci-42", ok.getValue());

        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("X-Bad\r\nInjected: 1"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("X-Bad: val\nnext"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("X-Bad: val\u0000nul"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Bad Header: 1"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Host: evil.example"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Connection: close"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Content-Length: 10"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Expect: 100-continue"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Upgrade: websocket"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("Accept-Encoding: gzip"));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateCustomHeader("X-Uni: caf\u00e9"));

        assertThrows(IllegalArgumentException.class, () -> new HttpRequest(
                HttpMethod.GET, URI.create("https://example.com/"), Map.of("X-Test", "bad\r\nvalue")));
        assertThrows(IllegalArgumentException.class, () -> new HttpRequest(
                HttpMethod.GET, URI.create("https://example.com/"), Map.of("Host", "evil.example")));
    }

    @Test
    void redactsSensitiveHeadersAndQueryParams() {
        assertEquals("[REDACTED]", Sanitizer.redactHeaderValue("Authorization", "Bearer secret-token"));
        assertEquals("[REDACTED]", Sanitizer.redactHeaderValue("Proxy-Authorization", "Basic abc"));
        assertEquals("[REDACTED]", Sanitizer.redactHeaderValue("Cookie", "sid=123"));
        assertEquals("[REDACTED]", Sanitizer.redactHeaderValue("Set-Cookie", "sid=123; HttpOnly"));
        assertEquals("[REDACTED]", Sanitizer.redactHeaderValue("X-Api-Key", "sk-123"));
        assertEquals("[REDACTED]", Sanitizer.redactHeaderValue("X-Auth-Token", "tok-999"));
        assertEquals("nosniff", Sanitizer.redactHeaderValue("X-Content-Type-Options", "nosniff"));

        String dirtyUrl = "https://example.com/callback?page=1&token=aaa&access_token=bbb&api_key=ccc&apikey=ddd"
                + "&key=eee&secret=fff&password=ggg&passwd=hhh&auth=iii&session=jjj&sessionid=kkk"
                + "&jwt=lll&code=mmm&sig=nnn&signature=ooo&keep=yes";
        String sanitized = Sanitizer.sanitizeUrl(dirtyUrl);
        assertTrue(sanitized.contains("page=1"));
        assertTrue(sanitized.contains("keep=yes"));
        for (String leak : List.of("aaa", "bbb", "ccc", "ddd", "eee", "fff", "ggg", "hhh",
                "iii", "jjj", "kkk", "lll", "mmm", "nnn", "ooo")) {
            assertFalse(sanitized.contains("=" + leak), "Unredacted secret found: " + leak);
        }
        assertTrue(sanitized.contains("token=[REDACTED]"));
        assertTrue(sanitized.contains("signature=[REDACTED]"));

        String encodedKeyUrl = "https://example.com/cb?%74oken=ENC_SECRET&access%5Ftoken=ENC_SECRET2&page=2";
        String sanitizedEncoded = Sanitizer.sanitizeUrl(encodedKeyUrl);
        assertFalse(sanitizedEncoded.contains("ENC_SECRET"));
        assertFalse(sanitizedEncoded.contains("ENC_SECRET2"));
        assertTrue(sanitizedEncoded.contains("page=2"));

        String fallbackFrag = "https://example.com/bad path#access_token=FRAG_SECRET";
        String sanitizedFrag = Sanitizer.sanitizeUrl(fallbackFrag);
        assertFalse(sanitizedFrag.contains("FRAG_SECRET"));

        String fallbackMultiAt = "https://user:FIRST_SECRET@SECOND_SECRET@example.com/bad path";
        String sanitizedMultiAt = Sanitizer.sanitizeUrl(fallbackMultiAt);
        assertFalse(sanitizedMultiAt.contains("FIRST_SECRET"));
        assertFalse(sanitizedMultiAt.contains("SECOND_SECRET"));
        assertTrue(sanitizedMultiAt.contains("[REDACTED]@example.com"));

        // Double-encoded query key and semicolon-delimited query parameter.
        String doubleEncoded = Sanitizer.sanitizeUrl("https://example.com/cb?%2574oken=DBL_SECRET&a=1;token=SEMI_SECRET&ok=1");
        assertFalse(doubleEncoded.contains("DBL_SECRET"));
        assertFalse(doubleEncoded.contains("SEMI_SECRET"));
        assertTrue(doubleEncoded.contains("a=1;token=[REDACTED]&ok=1"));

        // Additional sensitive headers.
        for (String h : List.of("X-CSRF-Token", "X-XSRF-Token", "X-Access-Token",
                "X-Session-Token", "X-Amz-Security-Token", "Private-Token", "X-Auth-Token", "Proxy-Authorization")) {
            assertTrue(Sanitizer.isSensitiveHeader(h), "Expected sensitive header: " + h);
            assertEquals("[REDACTED]", Sanitizer.redactHeaderValue(h, "secret"));
        }

        // Best-effort text snippet secret redaction (WP-001).
        String textSample = "{\"error\":\"sql\",\"secret\":\"API_BODY_SECRET_999\"} "
                + "password=DUMMY_BODY_PW_108 api_key: AK_12345 token='TOK_678' "
                + "Authorization: Bearer JWT_SECRET_ABC Basic dXNlcjpwYXNz "
                + "jdbc:postgresql://dbuser:dbpass@db.internal:5432/app";
        String redactedText = Sanitizer.redactSecretsInText(textSample);
        for (String leak : List.of("API_BODY_SECRET_999", "DUMMY_BODY_PW_108", "AK_12345",
                "TOK_678", "JWT_SECRET_ABC", "dXNlcjpwYXNz", "dbuser:dbpass")) {
            assertFalse(redactedText.contains(leak), "Unredacted body secret: " + leak + " in " + redactedText);
        }
        assertTrue(redactedText.contains("[REDACTED]"));
        assertTrue(redactedText.contains("db.internal:5432/app"));
        assertTrue(redactedText.contains("{\"error\":\"sql\""));
    }

    @Test
    void stripsAnsiAndControlCharactersAndTruncatesEvidence() {
        String raw = "hello\u001B[31mRED\u001B[0m\r\nworld\u0007\u0085!\u009B31mC1\u202Ebidi\u2066iso\u2069\uFFFE\uFFFF\uD800X\uDC00";
        String cleaned = Sanitizer.stripControlAndAnsi(raw);
        assertFalse(cleaned.contains("\u001B"));
        assertFalse(cleaned.contains("\r"));
        assertFalse(cleaned.contains("\n"));
        assertFalse(cleaned.contains("\u0007"));
        assertFalse(cleaned.contains("\u0085"));
        assertFalse(cleaned.contains("\u009B"));
        assertFalse(cleaned.contains("31m"));
        assertFalse(cleaned.contains("\u202E"));
        assertFalse(cleaned.contains("\u2066"));
        assertFalse(cleaned.contains("\u2069"));
        assertFalse(cleaned.contains("\uFFFE"));
        assertFalse(cleaned.contains("\uFFFF"));
        assertFalse(cleaned.contains("\uD800"));
        assertFalse(cleaned.contains("\uDC00"));
        assertTrue(cleaned.contains("RED"));
        assertTrue(cleaned.contains("C1"));

        String longEvidence = "A".repeat(450);
        String truncated = Sanitizer.sanitizeEvidence(longEvidence);
        assertEquals(Sanitizer.MAX_EVIDENCE_LENGTH, truncated.length());
        assertTrue(truncated.endsWith("..."));

        // Valid 4-byte emoji surrogate pair survives stripControlAndAnsi and is never split by truncate.
        String emoji = "\uD83D\uDE00";
        assertEquals("ok" + emoji + "end", Sanitizer.stripControlAndAnsi("ok" + emoji + "end"));
        String straddling = "A".repeat(Sanitizer.MAX_EVIDENCE_LENGTH - 4) + emoji + "B".repeat(20);
        String truncEmoji = Sanitizer.sanitizeEvidence(straddling);
        assertTrue(truncEmoji.length() <= Sanitizer.MAX_EVIDENCE_LENGTH);
        assertTrue(truncEmoji.endsWith("..."));
        assertFalse(truncEmoji.contains("\uD83D"), "High surrogate must not be left dangling");
        assertFalse(truncEmoji.contains("\uDE00"), "Low surrogate must not remain orphaned");
        assertEquals("", Sanitizer.truncate(emoji, 1));
        assertEquals("a", Sanitizer.truncate("a" + emoji, 2));
    }

    @Test
    void validatesInputAndOutputPathsSafely(@TempDir Path tempDir) throws Exception {
        Path validFile = tempDir.resolve("targets.txt");
        Files.writeString(validFile, "https://example.com/\n");
        assertEquals(validFile.toRealPath(), Sanitizer.validateInputFile(validFile));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateInputFile(tempDir));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateInputFile(tempDir.resolve("missing.txt")));

        Path outDir = Sanitizer.validateAndPrepareOutputDir(tempDir.resolve("reports"));
        Path report = Sanitizer.safeReportFile(outDir, ReportFormat.SARIF);
        assertEquals("wireprism-report.sarif", report.getFileName().toString());
        assertTrue(report.startsWith(outDir));
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.validateAndPrepareOutputDir(validFile));
    }

    @Test
    void coversV120SanitizerKeysStrictTargetUtf8AndSeveritySanitization(@TempDir Path tempDir) throws Exception {
        // WP-005: expanded SENSITIVE_QUERY_PARAMS.
        String url = "https://example.com/cb?csrf=c1&csrftoken=c2&xsrf=c3&id_token=i4&refresh_token=r5"
                + "&bearer=b6&sid=s7&phpsessid=p8&jsessionid=j9&state=st10&nonce=n11&keep=ok";
        String safe = Sanitizer.sanitizeUrl(url);
        for (String leak : List.of("c1", "c2", "c3", "i4", "r5", "b6", "s7", "p8", "j9", "st10", "n11")) {
            assertFalse(safe.contains("=" + leak), "Unredacted param leaked: " + leak + " in " + safe);
        }
        assertTrue(safe.contains("keep=ok"));

        // WP-005: expanded SECRET_KEYS.
        String snippet = "refresh_token=RT_VAL id_token='ID_VAL' sessionid=\"SID_VAL\" "
                + "PHPSESSID=PHP_VAL Cookie: sid=CK_VAL X-API-Key: KEY_VAL";
        String redacted = Sanitizer.redactSecretsInText(snippet);
        for (String leak : List.of("RT_VAL", "ID_VAL", "SID_VAL", "PHP_VAL", "CK_VAL", "KEY_VAL")) {
            assertFalse(redacted.contains(leak), "Unredacted error secret: " + leak + " in " + redacted);
        }

        // WP-006: TargetLoader rejects malformed UTF-8 strictly.
        Path badUtf8 = tempDir.resolve("bad-targets.txt");
        Files.write(badUtf8, new byte[]{(byte) 0xFF, (byte) 0xFE, (byte) 0xFD});
        ScopeValidator validator = new ScopeValidator(List.of("example.com"), false);
        assertThrows(IllegalArgumentException.class, () -> TargetLoader.loadTargets(List.of(), badUtf8, validator));

        // WP-007: Severity.parse strips ANSI/controls and truncates invalid input.
        IllegalArgumentException sevEx = assertThrows(IllegalArgumentException.class,
                () -> com.wireprism.model.Severity.parse("bad\u001B[31m\r\n" + "X".repeat(200)));
        assertFalse(sevEx.getMessage().contains("\u001B"));
        assertFalse(sevEx.getMessage().contains("\r"));
        assertFalse(sevEx.getMessage().contains("\n"));
        assertTrue(sevEx.getMessage().length() < 160);
    }
}

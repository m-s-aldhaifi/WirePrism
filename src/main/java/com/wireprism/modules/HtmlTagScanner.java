package com.wireprism.modules;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Single-pass, strictly linear HTML tag scanner (zero backtracking regexes, zero external parser).
 * Skips comments, declarations, processing instructions, closing tags, and raw/escapable-raw
 * element bodies ({@code script}, {@code style}, {@code noscript}, {@code textarea}).
 */
public final class HtmlTagScanner {
    private static final int MAX_ATTRIBUTES_PER_TAG = 32;
    private static final int MAX_ATTR_NAME_CHARS = 64;
    private static final int MAX_ATTR_VALUE_CHARS = 4096;
    private static final int MAX_COMMENT_CHARS = 4096;

    @FunctionalInterface
    public interface TagConsumer {
        /**
         * Invoked for each parsed opening/self-closing tag outside ignored contexts.
         *
         * @return {@code true} to continue scanning, {@code false} to stop early
         */
        boolean onTag(String lowerTagName, Map<String, String> lowerAttributes);
    }

    @FunctionalInterface
    public interface CommentConsumer {
        /**
         * Invoked for each HTML comment body ({@code <!-- ... -->}) bounded to {@value #MAX_COMMENT_CHARS} chars.
         *
         * @return {@code true} to continue scanning, {@code false} to stop early
         */
        boolean onComment(String commentBody);
    }

    private HtmlTagScanner() {
    }

    public static void scan(String html, int maxChars, TagConsumer consumer) {
        scan(html, maxChars, false, consumer, null);
    }

    public static void scan(
            String html,
            int maxChars,
            boolean reportRawOpenTags,
            TagConsumer consumer,
            CommentConsumer commentConsumer
    ) {
        if (html == null || html.isEmpty() || maxChars <= 0 || (consumer == null && commentConsumer == null)) {
            return;
        }
        int limit = Math.min(html.length(), maxChars);
        int i = 0;

        while (i < limit) {
            int lt = html.indexOf('<', i);
            if (lt < 0 || lt >= limit) {
                break;
            }

            if (startsWithAt(html, lt, limit, "<!--")) {
                int end = indexOfIgnoreCase(html, "-->", lt + 4, limit);
                if (end < 0) {
                    break;
                }
                if (commentConsumer != null) {
                    int bodyEnd = Math.min(end, lt + 4 + MAX_COMMENT_CHARS);
                    if (!commentConsumer.onComment(html.substring(lt + 4, bodyEnd))) {
                        break;
                    }
                }
                i = end + 3;
                continue;
            }

            if (lt + 1 >= limit) {
                break;
            }
            char next = html.charAt(lt + 1);
            if (next == '!' || next == '?') {
                int gt = html.indexOf('>', lt + 2);
                if (gt < 0 || gt >= limit) {
                    break;
                }
                i = gt + 1;
                continue;
            }

            if (next == '/') {
                int gt = html.indexOf('>', lt + 2);
                if (gt < 0 || gt >= limit) {
                    break;
                }
                i = gt + 1;
                continue;
            }

            if (!isAsciiLetter(next)) {
                i = lt + 1;
                continue;
            }

            // Read tag name.
            int nameStart = lt + 1;
            int p = nameStart;
            while (p < limit && isTagNameChar(html.charAt(p))) {
                p++;
            }
            String tagName = html.substring(nameStart, p).toLowerCase(Locale.ROOT);

            // Parse attributes linearly until unquoted '>' or '/>'.
            Map<String, String> attrs = new LinkedHashMap<>();
            boolean selfClosing = false;
            boolean foundTagEnd = false;
            while (p < limit) {
                p = skipWhitespace(html, p, limit);
                if (p >= limit) {
                    break;
                }
                char c = html.charAt(p);
                if (c == '>') {
                    p++;
                    foundTagEnd = true;
                    break;
                }
                if (c == '/') {
                    if (p + 1 < limit && html.charAt(p + 1) == '>') {
                        selfClosing = true;
                        p += 2;
                        foundTagEnd = true;
                        break;
                    }
                    p++;
                    continue;
                }

                int attrStart = p;
                while (p < limit && isAttrNameChar(html.charAt(p))) {
                    p++;
                }
                if (p == attrStart) {
                    p++;
                    continue;
                }
                String attrName = html.substring(attrStart, Math.min(p, attrStart + MAX_ATTR_NAME_CHARS))
                        .toLowerCase(Locale.ROOT);
                p = skipWhitespace(html, p, limit);
                String attrValue = "";
                if (p < limit && html.charAt(p) == '=') {
                    p++;
                    p = skipWhitespace(html, p, limit);
                    if (p < limit) {
                        char q = html.charAt(p);
                        if (q == '"' || q == '\'') {
                            int valStart = p + 1;
                            int valEnd = html.indexOf(q, valStart);
                            if (valEnd < 0 || valEnd >= limit) {
                                // Unclosed quote: stop safely to avoid misparsing the rest of the document.
                                return;
                            }
                            int boundedEnd = Math.min(valEnd, valStart + MAX_ATTR_VALUE_CHARS);
                            attrValue = decodeEntities(html.substring(valStart, boundedEnd));
                            p = valEnd + 1;
                        } else {
                            int valStart = p;
                            while (p < limit && !isHtmlWhitespace(html.charAt(p)) && html.charAt(p) != '>') {
                                p++;
                            }
                            int boundedEnd = Math.min(p, valStart + MAX_ATTR_VALUE_CHARS);
                            attrValue = decodeEntities(html.substring(valStart, boundedEnd));
                        }
                    }
                }
                if (attrs.size() < MAX_ATTRIBUTES_PER_TAG) {
                    // Per HTML5 spec, first attribute occurrence wins.
                    attrs.putIfAbsent(attrName, attrValue);
                }
            }

            if (!foundTagEnd) {
                break;
            }
            i = p;

            if (isIgnoredRawElement(tagName)) {
                if (reportRawOpenTags && consumer != null && !consumer.onTag(tagName, attrs)) {
                    break;
                }
                if (!selfClosing) {
                    int closePos = findClosingRawTagEnd(html, tagName, i, limit);
                    if (closePos < 0) {
                        break;
                    }
                    i = closePos;
                }
                continue;
            }

            if (consumer != null && !consumer.onTag(tagName, attrs)) {
                break;
            }
        }
    }

    private static boolean isIgnoredRawElement(String lowerTag) {
        return "script".equals(lowerTag)
                || "style".equals(lowerTag)
                || "noscript".equals(lowerTag)
                || "textarea".equals(lowerTag);
    }

    private static int findClosingRawTagEnd(String html, String lowerTag, int from, int limit) {
        String marker = "</" + lowerTag;
        int pos = from;
        while (pos < limit) {
            int found = indexOfIgnoreCase(html, marker, pos, limit);
            if (found < 0) {
                return -1;
            }
            int after = found + marker.length();
            if (after >= limit) {
                return -1;
            }
            char next = html.charAt(after);
            if (next == '>' || next == '/' || isHtmlWhitespace(next)) {
                int gt = html.indexOf('>', after);
                if (gt < 0 || gt >= limit) {
                    return -1;
                }
                return gt + 1;
            }
            pos = after;
        }
        return -1;
    }

    private static int indexOfIgnoreCase(String haystack, String needleLower, int from, int limit) {
        int needleLen = needleLower.length();
        int maxStart = limit - needleLen;
        if (maxStart < from) {
            return -1;
        }
        char first = needleLower.charAt(0);
        for (int i = from; i <= maxStart; i++) {
            if (toAsciiLower(haystack.charAt(i)) != first) {
                continue;
            }
            boolean match = true;
            for (int j = 1; j < needleLen; j++) {
                if (toAsciiLower(haystack.charAt(i + j)) != needleLower.charAt(j)) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return i;
            }
        }
        return -1;
    }

    private static boolean startsWithAt(String haystack, int offset, int limit, String prefix) {
        int len = prefix.length();
        if (offset + len > limit) {
            return false;
        }
        return haystack.regionMatches(offset, prefix, 0, len);
    }

    private static int skipWhitespace(String s, int pos, int limit) {
        while (pos < limit && isHtmlWhitespace(s.charAt(pos))) {
            pos++;
        }
        return pos;
    }

    private static boolean isHtmlWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static char toAsciiLower(char c) {
        return (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
    }

    private static boolean isTagNameChar(char c) {
        return isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '-' || c == ':' || c == '_';
    }

    private static boolean isAttrNameChar(char c) {
        return !isHtmlWhitespace(c) && c != '=' && c != '>' && c != '/' && c != '"' && c != '\'' && c != '<';
    }

    static String decodeEntities(String input) {
        if (input.indexOf('&') < 0) {
            return input;
        }
        StringBuilder out = new StringBuilder(input.length());
        int len = input.length();
        int i = 0;
        while (i < len) {
            char c = input.charAt(i);
            if (c != '&') {
                out.append(c);
                i++;
                continue;
            }
            int maxSemi = Math.min(len, i + 11);
            int semi = -1;
            for (int k = i + 1; k < maxSemi; k++) {
                if (input.charAt(k) == ';') {
                    semi = k;
                    break;
                }
            }
            if (semi > i + 1) {
                String entity = input.substring(i + 1, semi);
                String decoded = resolveEntity(entity);
                if (decoded != null) {
                    out.append(decoded);
                    i = semi + 1;
                    continue;
                }
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static String resolveEntity(String entity) {
        if ("amp".equalsIgnoreCase(entity)) {
            return "&";
        }
        if ("lt".equalsIgnoreCase(entity)) {
            return "<";
        }
        if ("gt".equalsIgnoreCase(entity)) {
            return ">";
        }
        if ("quot".equalsIgnoreCase(entity)) {
            return "\"";
        }
        if ("apos".equalsIgnoreCase(entity)) {
            return "'";
        }
        if (entity.startsWith("#x") || entity.startsWith("#X")) {
            return parseNumericEntity(entity.substring(2), 16);
        }
        if (entity.startsWith("#")) {
            return parseNumericEntity(entity.substring(1), 10);
        }
        return null;
    }

    private static String parseNumericEntity(String digits, int radix) {
        if (digits.isEmpty() || digits.length() > 7) {
            return null;
        }
        try {
            int cp = Integer.parseInt(digits, radix);
            if (cp >= 0x20 && cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                return new String(Character.toChars(cp));
            }
        } catch (NumberFormatException ignored) {
            // Leave unrecognized entity literal intact.
        }
        return null;
    }
}

package com.wireprism.model;

import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Official FIRST CVSS v3.1 Base Score calculator using exact decimal arithmetic and the
 * Appendix A integer Roundup algorithm to eliminate IEEE-754 floating-point drift.
 */
public final class CvssV31Calculator {
    private static final MathContext MC = MathContext.DECIMAL128;

    private static final Pattern VECTOR_PATTERN = Pattern.compile(
            "^CVSS:3\\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$");

    private static final BigDecimal ZERO = BigDecimal.ZERO;
    private static final BigDecimal ONE = BigDecimal.ONE;
    private static final BigDecimal TEN = BigDecimal.TEN;
    private static final BigDecimal FACTOR_EXPLOITABILITY = new BigDecimal("8.22");
    private static final BigDecimal FACTOR_IMPACT_UNCHANGED = new BigDecimal("6.42");
    private static final BigDecimal FACTOR_IMPACT_CHANGED_A = new BigDecimal("7.52");
    private static final BigDecimal OFFSET_IMPACT_CHANGED_A = new BigDecimal("0.029");
    private static final BigDecimal FACTOR_IMPACT_CHANGED_B = new BigDecimal("3.25");
    private static final BigDecimal OFFSET_IMPACT_CHANGED_B = new BigDecimal("0.02");
    private static final BigDecimal FACTOR_SCOPE_CHANGED = new BigDecimal("1.08");
    private static final BigDecimal HUNDRED_THOUSAND = BigDecimal.valueOf(100_000L);
    private static final long TEN_THOUSAND = 10_000L;

    private CvssV31Calculator() {
    }

    /**
     * Parses a CVSS v3.1 base vector and calculates its exact Base Score and qualitative rating.
     */
    public static CvssAssessment assess(String vector) {
        if (vector == null || !VECTOR_PATTERN.matcher(vector).matches()) {
            throw new IllegalArgumentException("Invalid CVSS v3.1 base vector: " + vector);
        }

        String[] parts = vector.split("/");
        Map<String, String> metrics = new HashMap<>(8);
        for (int i = 1; i < parts.length; i++) {
            int sep = parts[i].indexOf(':');
            metrics.put(parts[i].substring(0, sep), parts[i].substring(sep + 1));
        }

        boolean scopeChanged = "C".equals(metrics.get("S"));
        BigDecimal av = attackVector(metrics.get("AV"));
        BigDecimal ac = attackComplexity(metrics.get("AC"));
        BigDecimal pr = privilegesRequired(metrics.get("PR"), scopeChanged);
        BigDecimal ui = userInteraction(metrics.get("UI"));
        BigDecimal c = ciaMetric(metrics.get("C"));
        BigDecimal i = ciaMetric(metrics.get("I"));
        BigDecimal a = ciaMetric(metrics.get("A"));

        BigDecimal iss = ONE.subtract(
                ONE.subtract(c, MC).multiply(ONE.subtract(i, MC), MC).multiply(ONE.subtract(a, MC), MC),
                MC
        );

        BigDecimal impact;
        if (!scopeChanged) {
            impact = FACTOR_IMPACT_UNCHANGED.multiply(iss, MC);
        } else {
            BigDecimal termA = FACTOR_IMPACT_CHANGED_A.multiply(iss.subtract(OFFSET_IMPACT_CHANGED_A, MC), MC);
            BigDecimal baseB = iss.subtract(OFFSET_IMPACT_CHANGED_B, MC);
            BigDecimal termB = FACTOR_IMPACT_CHANGED_B.multiply(baseB.pow(15, MC), MC);
            impact = termA.subtract(termB, MC);
        }

        BigDecimal baseScore;
        if (impact.compareTo(ZERO) <= 0) {
            baseScore = ZERO.setScale(1, RoundingMode.UNNECESSARY);
        } else {
            BigDecimal exploitability = FACTOR_EXPLOITABILITY
                    .multiply(av, MC)
                    .multiply(ac, MC)
                    .multiply(pr, MC)
                    .multiply(ui, MC);
            BigDecimal raw = impact.add(exploitability, MC);
            if (scopeChanged) {
                raw = FACTOR_SCOPE_CHANGED.multiply(raw, MC);
            }
            BigDecimal capped = raw.min(TEN);
            baseScore = roundup(capped);
        }

        double numericScore = baseScore.doubleValue();
        return new CvssAssessment(vector, numericScore, qualitativeRating(baseScore), CvssAssessment.BASELINE_DISCLAIMER);
    }

    /**
     * FIRST CVSS v3.1 Appendix A Roundup implementation using integer arithmetic over scaled decimals.
     */
    static BigDecimal roundup(BigDecimal input) {
        long intValue = input.multiply(HUNDRED_THOUSAND, MC)
                .setScale(0, RoundingMode.HALF_UP)
                .longValueExact();
        if (intValue % TEN_THOUSAND == 0L) {
            return BigDecimal.valueOf(intValue)
                    .divide(HUNDRED_THOUSAND, 1, RoundingMode.UNNECESSARY);
        }
        long tenths = Math.floorDiv(intValue, TEN_THOUSAND) + 1L;
        return BigDecimal.valueOf(tenths, 1);
    }

    static String qualitativeRating(BigDecimal score) {
        if (score.compareTo(ZERO) == 0) {
            return "None";
        }
        if (score.compareTo(new BigDecimal("4.0")) < 0) {
            return "Low";
        }
        if (score.compareTo(new BigDecimal("7.0")) < 0) {
            return "Medium";
        }
        if (score.compareTo(new BigDecimal("9.0")) < 0) {
            return "High";
        }
        return "Critical";
    }

    private static BigDecimal attackVector(String code) {
        return switch (code) {
            case "N" -> new BigDecimal("0.85");
            case "A" -> new BigDecimal("0.62");
            case "L" -> new BigDecimal("0.55");
            case "P" -> new BigDecimal("0.20");
            default -> throw new IllegalArgumentException("Unknown AV metric: " + code);
        };
    }

    private static BigDecimal attackComplexity(String code) {
        return switch (code) {
            case "L" -> new BigDecimal("0.77");
            case "H" -> new BigDecimal("0.44");
            default -> throw new IllegalArgumentException("Unknown AC metric: " + code);
        };
    }

    private static BigDecimal privilegesRequired(String code, boolean scopeChanged) {
        return switch (code) {
            case "N" -> new BigDecimal("0.85");
            case "L" -> scopeChanged ? new BigDecimal("0.68") : new BigDecimal("0.62");
            case "H" -> scopeChanged ? new BigDecimal("0.50") : new BigDecimal("0.27");
            default -> throw new IllegalArgumentException("Unknown PR metric: " + code);
        };
    }

    private static BigDecimal userInteraction(String code) {
        return switch (code) {
            case "N" -> new BigDecimal("0.85");
            case "R" -> new BigDecimal("0.62");
            default -> throw new IllegalArgumentException("Unknown UI metric: " + code);
        };
    }

    private static BigDecimal ciaMetric(String code) {
        return switch (code) {
            case "H" -> new BigDecimal("0.56");
            case "L" -> new BigDecimal("0.22");
            case "N" -> ZERO;
            default -> throw new IllegalArgumentException("Unknown CIA metric: " + code);
        };
    }
}

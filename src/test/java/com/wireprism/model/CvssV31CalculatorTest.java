package com.wireprism.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CvssV31CalculatorTest {

    @ParameterizedTest(name = "{0} -> {1} ({2})")
    @CsvSource({
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N, 0.0, None",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N, 0.0, None",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H, 10.0, Critical",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 9.8, Critical",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H, 8.1, High",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N, 7.5, High",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L, 7.3, High",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, 6.5, Medium",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N, 6.1, Medium",
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, 5.5, Medium",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N, 5.3, Medium",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N, 4.7, Medium",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N, 4.3, Medium",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N, 3.7, Low",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N, 3.1, Low",
            "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L, 1.6, Low"
    })
    void computesOfficialFirstReferenceVectors(String vector, double expectedScore, String expectedRating) {
        CvssAssessment assessment = CvssV31Calculator.assess(vector);
        assertEquals(vector, assessment.vector());
        assertEquals(expectedScore, assessment.baseScore(), 0.0001);
        assertEquals(expectedRating, assessment.rating());
        assertTrue(assessment.disclaimer().contains("Baseline Posture Estimate"));
    }

    @Test
    void roundupAvoidsFloatDrift() {
        assertEquals("4.0", CvssV31Calculator.roundup(new java.math.BigDecimal("4.00000")).toPlainString());
        assertEquals("4.0", CvssV31Calculator.roundup(new java.math.BigDecimal("4.000004")).toPlainString());
        assertEquals("4.1", CvssV31Calculator.roundup(new java.math.BigDecimal("4.02")).toPlainString());
        assertEquals("7.4", CvssV31Calculator.roundup(new java.math.BigDecimal("7.30001")).toPlainString());
    }

    @Test
    void rejectsMalformedVectors() {
        assertThrows(IllegalArgumentException.class, () -> CvssV31Calculator.assess(null));
        assertThrows(IllegalArgumentException.class, () -> CvssV31Calculator.assess(""));
        assertThrows(IllegalArgumentException.class, () -> CvssV31Calculator.assess("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
        assertThrows(IllegalArgumentException.class, () -> CvssV31Calculator.assess("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
    }
}

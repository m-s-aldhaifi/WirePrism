package com.wireprism.model;

import com.wireprism.config.Sanitizer;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Immutable result of comparing current scan findings against a previous WirePrism JSON report.
 */
public record BaselineDiff(
        boolean enabled,
        String baselinePath,
        int newCount,
        int existingCount,
        int resolvedCount,
        boolean targetSetChanged,
        List<String> newFingerprints,
        Set<String> existingFingerprints
) {
    public BaselineDiff {
        baselinePath = (baselinePath == null || baselinePath.isBlank())
                ? null
                : Sanitizer.truncate(Sanitizer.stripControlAndAnsi(baselinePath.trim()), 128);
        newFingerprints = newFingerprints == null
                ? List.of()
                : List.copyOf(new TreeSet<>(newFingerprints));
        existingFingerprints = existingFingerprints == null
                ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(existingFingerprints));
    }

    public static BaselineDiff disabled() {
        return new BaselineDiff(false, null, 0, 0, 0, false, List.of(), Set.of());
    }

    public boolean isNew(Finding finding) {
        if (!enabled || finding == null) {
            return false;
        }
        String fp = FindingFingerprint.of(finding);
        return !existingFingerprints.contains(fp);
    }

    public boolean isExisting(Finding finding) {
        if (!enabled || finding == null) {
            return false;
        }
        return existingFingerprints.contains(FindingFingerprint.of(finding));
    }
}

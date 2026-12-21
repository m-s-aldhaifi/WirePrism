package com.wireprism.report;

import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Generates an immutable report artifact in a specific fixed-filename format.
 */
public interface ReportGenerator {
    ReportFormat format();

    Path generate(ScanReport report, Path canonicalOutputDir) throws IOException;
}

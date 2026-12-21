package com.wireprism.report;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Generates a standalone, offline, CSP-locked HTML report using Thymeleaf {@code th:text}
 * exclusively (zero {@code th:utext}, zero external CDNs, zero JavaScript).
 */
public final class HtmlReportGenerator implements ReportGenerator {
    private final TemplateEngine templateEngine;

    public HtmlReportGenerator() {
        ClassLoaderTemplateResolver resolver = new ClassLoaderTemplateResolver();
        resolver.setPrefix("templates/");
        resolver.setSuffix(".html");
        resolver.setTemplateMode(TemplateMode.HTML);
        resolver.setCharacterEncoding(StandardCharsets.UTF_8.name());
        resolver.setCacheable(true);

        this.templateEngine = new TemplateEngine();
        this.templateEngine.setTemplateResolver(resolver);
    }

    @Override
    public ReportFormat format() {
        return ReportFormat.HTML;
    }

    @Override
    public Path generate(ScanReport report, Path canonicalOutputDir) throws IOException {
        Context context = ReportContextSupport.buildContext(report);
        String html = templateEngine.process("report-html", context);
        Path targetFile = Sanitizer.safeReportFile(canonicalOutputDir, ReportFormat.HTML);
        ReportContextSupport.writeAtomically(targetFile,
                tempFile -> Files.writeString(tempFile, html, StandardCharsets.UTF_8));
        return targetFile;
    }
}

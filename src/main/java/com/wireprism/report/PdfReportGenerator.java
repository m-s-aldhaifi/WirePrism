package com.wireprism.report;

import com.openhtmltopdf.extend.FSUriResolver;
import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import com.openhtmltopdf.util.Diagnostic;
import com.openhtmltopdf.util.XRLog;
import com.openhtmltopdf.util.XRLogger;
import com.wireprism.config.Sanitizer;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.logging.Level;

/**
 * Generates a PDF report from a dedicated well-formed XHTML template (Thymeleaf XML mode)
 * parsed with an XXE-hardened {@link DocumentBuilderFactory} and rendered with a deny-all
 * {@link FSUriResolver} to eliminate SSRF and local file inclusion during PDF rendering.
 */
public final class PdfReportGenerator implements ReportGenerator {
    private static final FSUriResolver DENY_ALL_URI_RESOLVER = (baseUri, uri) -> null;

    static {
        // Bridge OpenHTMLtoPDF logs to SLF4J so WARNING/SEVERE rendering diagnostics surface cleanly
        // without flooding stderr with INFO/FINE startup noise.
        XRLog.setLoggerImpl(new Slf4jXrLogger());
    }

    private final TemplateEngine templateEngine;

    public PdfReportGenerator() {
        ClassLoaderTemplateResolver resolver = new ClassLoaderTemplateResolver();
        resolver.setPrefix("templates/");
        resolver.setSuffix(".xhtml");
        resolver.setTemplateMode(TemplateMode.XML);
        resolver.setCharacterEncoding(StandardCharsets.UTF_8.name());
        resolver.setCacheable(true);

        this.templateEngine = new TemplateEngine();
        this.templateEngine.setTemplateResolver(resolver);
    }

    @Override
    public ReportFormat format() {
        return ReportFormat.PDF;
    }

    @Override
    public Path generate(ScanReport report, Path canonicalOutputDir) throws IOException {
        Context context = ReportContextSupport.buildContext(report);
        String xhtml = templateEngine.process("report-pdf", context);
        Document document = parseHardenedXhtml(xhtml);

        Path targetFile = Sanitizer.safeReportFile(canonicalOutputDir, ReportFormat.PDF);
        ReportContextSupport.writeAtomically(targetFile, tempFile -> {
            try (OutputStream out = Files.newOutputStream(tempFile)) {
                PdfRendererBuilder builder = new PdfRendererBuilder();
                builder.useUriResolver(DENY_ALL_URI_RESOLVER);
                builder.withW3cDocument(document, null);
                builder.toStream(out);
                builder.run();
            } catch (Exception ex) {
                throw new IOException("PDF report rendering failed: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
            }
        });
        return targetFile;
    }

    static final class Slf4jXrLogger implements XRLogger {
        private static String loggerName(String where) {
            String sanitized = Sanitizer.sanitizeForLog(where);
            if (sanitized.isEmpty()) {
                return "com.openhtmltopdf";
            }
            String safeCategory = sanitized.replaceAll("[^A-Za-z0-9._-]", "_");
            return "com.openhtmltopdf." + safeCategory;
        }

        @Override
        public void log(String where, Level level, String msg) {
            log(where, level, msg, null);
        }

        @Override
        public void log(String where, Level level, String msg, Throwable th) {
            if (level == null || level.intValue() < Level.WARNING.intValue()) {
                return;
            }
            Logger logger = LoggerFactory.getLogger(loggerName(where));
            String cleaned = Sanitizer.sanitizeForLog(msg);
            if (th != null) {
                String causeText = th.getClass().getSimpleName()
                        + (th.getMessage() == null ? "" : ": " + th.getMessage());
                cleaned = cleaned.isEmpty()
                        ? Sanitizer.sanitizeForLog(causeText)
                        : cleaned + " [" + Sanitizer.sanitizeForLog(causeText) + "]";
            }
            if (level.intValue() >= Level.SEVERE.intValue()) {
                logger.error(cleaned);
            } else {
                logger.warn(cleaned);
            }
        }

        @Override
        public void setLevel(String logger, Level level) {
            // Effective thresholds are controlled by SLF4J/Logback (logback.xml).
        }

        @Override
        public boolean isLogLevelEnabled(Diagnostic diagnostic) {
            if (diagnostic == null || diagnostic.getLevel() == null) {
                return false;
            }
            int levelValue = diagnostic.getLevel().intValue();
            if (levelValue < Level.WARNING.intValue()) {
                return false;
            }
            Logger logger = LoggerFactory.getLogger(loggerName(null));
            return levelValue >= Level.SEVERE.intValue() ? logger.isErrorEnabled() : logger.isWarnEnabled();
        }
    }

    private static Document parseHardenedXhtml(String xhtml) throws IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        try {
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setEntityResolver((publicId, systemId) -> new InputSource(new StringReader("")));
            return builder.parse(new InputSource(new StringReader(xhtml)));
        } catch (ParserConfigurationException | SAXException ex) {
            throw new IOException("Hardened XHTML parse failed: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }
    }
}

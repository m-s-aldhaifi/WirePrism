package com.wireprism.cli;

import com.wireprism.config.ConfigLoader;
import com.wireprism.config.CrawlConfig;
import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.config.ScopeViolationException;
import com.wireprism.config.TargetLoader;
import com.wireprism.engine.ScanEngine;
import com.wireprism.engine.SiteCrawler;
import com.wireprism.http.HttpClientService;
import com.wireprism.http.JdkHttpClientService;
import com.wireprism.model.BaselineDiff;
import com.wireprism.model.CrawlStats;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.ModuleRegistry;
import com.wireprism.modules.VulnerabilityModule;
import com.wireprism.report.BaselineLoader;
import com.wireprism.report.HtmlReportGenerator;
import com.wireprism.report.JsonReportGenerator;
import com.wireprism.report.PdfReportGenerator;
import com.wireprism.report.ReportContextSupport;
import com.wireprism.report.ReportGenerator;
import com.wireprism.report.SarifReportGenerator;
import com.wireprism.ui.WirePrismWebUiServer;
import picocli.AutoComplete;
import picocli.CommandLine;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.IVersionProvider;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

import java.awt.Desktop;
import java.awt.GraphicsEnvironment;
import java.io.IOException;
import java.io.PrintWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.function.Function;

/**
 * Picocli entrypoint for WirePrism — strictly passive CLI Web Security &amp; Policy Auditor.
 *
 * <p>Supports ergonomic v1.1 subcommands ({@code scan}, {@code init}, {@code ui}, {@code modules},
 * {@code completion}) while retaining 100% backward compatibility with legacy v1.0 root flags.
 *
 * <p>Exit codes:
 * <ul>
 *   <li>{@code 0} — Clean scan below {@code --fail-on}, {@code --fail-on none}, or utility command success</li>
 *   <li>{@code 1} — Configuration, scope, input, runtime error, or all targets unreachable</li>
 *   <li>{@code 2} — Completed scan with findings meeting or exceeding {@code --fail-on} threshold</li>
 * </ul>
 */
@Command(
        name = "wireprism",
        mixinStandardHelpOptions = true,
        sortOptions = false,
        versionProvider = WirePrismCli.VersionProvider.class,
        description = "Strictly passive CLI Web Security & Policy Auditor (GET/HEAD baseline requests only; zero active payloads).",
        subcommands = {
                WirePrismCli.ScanCommand.class,
                WirePrismCli.InitCommand.class,
                WirePrismCli.UiCommand.class,
                WirePrismCli.ModulesCommand.class,
                WirePrismCli.CompletionCommand.class
        },
        footer = {
                "",
                "Examples:",
                "  wireprism scan https://example.com/",
                "  wireprism scan https://example.com/ --crawl -f html,pdf,json,sarif -o ./reports",
                "  wireprism scan https://example.com/ --header-env Authorization=API_AUTH_HEADER",
                "  wireprism scan -c wireprism.yaml --baseline prev-report.json --fail-on medium",
                "  wireprism ui --open",
                "",
                "Exit Status:",
                "  0  Clean scan below --fail-on (or --fail-on none), or utility command succeeded",
                "  1  Configuration, scope, input, runtime error, or all targets failed/unreachable",
                "  2  Completed scan with findings meeting or exceeding --fail-on threshold",
                "",
                "See also: 'wireprism scan --help' and 'man wireprism'."
        }
)
public final class WirePrismCli implements Callable<Integer> {
    public static final int EXIT_OK = 0;
    public static final int EXIT_ERROR = 1;
    public static final int EXIT_FINDINGS = 2;

    @Mixin
    private ScanOptions scanOptions = new ScanOptions();

    @Option(names = "--list-modules", description = "List available passive audit modules and exit.")
    private boolean listModules;

    @Spec
    private CommandSpec commandSpec;

    private final ModuleRegistry moduleRegistry;
    private final Function<String, String> envLookup;

    public WirePrismCli() {
        this(new ModuleRegistry(), System::getenv);
    }

    WirePrismCli(ModuleRegistry moduleRegistry) {
        this(moduleRegistry, System::getenv);
    }

    WirePrismCli(ModuleRegistry moduleRegistry, Function<String, String> envLookup) {
        this.moduleRegistry = moduleRegistry;
        this.envLookup = envLookup;
    }

    public static void main(String[] args) {
        int exitCode = new CommandLine(new WirePrismCli()).execute(args);
        System.exit(exitCode);
    }

    @Override
    public Integer call() {
        PrintWriter out = commandSpec.commandLine().getOut();
        PrintWriter err = commandSpec.commandLine().getErr();

        if (listModules) {
            printModules(out, moduleRegistry);
            return EXIT_OK;
        }

        List<String> originalArgs = commandSpec.commandLine().getParseResult().originalArgs();
        if (originalArgs.isEmpty()) {
            printQuickStart(out);
            return EXIT_OK;
        }

        // Legacy root-level execution remains strictly fail-closed (explicit --allow-host or YAML allowHosts required).
        return runScan(commandSpec, scanOptions, List.of(), false, moduleRegistry, envLookup, out, err);
    }

    public static final class VersionProvider implements IVersionProvider {
        @Override
        public String[] getVersion() {
            return new String[]{ScanReport.TOOL_NAME + " " + ScanReport.TOOL_VERSION};
        }
    }

    static final class ScanOptions {
        @ArgGroup(exclusive = false, heading = "%nTarget & Scope:%n")
        TargetScopeGroup targetScope = new TargetScopeGroup();

        @ArgGroup(exclusive = false, heading = "%nCrawling:%n")
        CrawlGroup crawlGroup = new CrawlGroup();

        @ArgGroup(exclusive = false, heading = "%nOutput & Reports:%n")
        OutputGroup outputGroup = new OutputGroup();

        @ArgGroup(exclusive = false, heading = "%nNetwork & Limits:%n")
        NetworkGroup networkGroup = new NetworkGroup();

        @ArgGroup(exclusive = false, heading = "%nSecurity Gates & Config:%n")
        SecurityConfigGroup securityGroup = new SecurityConfigGroup();

        @ArgGroup(exclusive = false, heading = "%nDisplay:%n")
        DisplayGroup displayGroup = new DisplayGroup();

        static final class TargetScopeGroup {
            @Option(names = {"-t", "--target"}, description = "Target HTTP/HTTPS URL (repeatable).")
            List<String> targets = new ArrayList<>();

            @Option(names = "--targets-file", description = "Path to file listing target URLs (one per line, # comments allowed).")
            Path targetsFile;

            @Option(names = "--allow-host", description = "Explicitly permitted host or host:port (repeatable or comma-separated).")
            List<String> allowHosts = new ArrayList<>();

            @Option(names = "--include-www",
                    description = "Opt-in: also allow exact www.<host> sibling for public DNS names (never IPs).")
            boolean includeWww;

            @Option(names = {"--local", "--allow-private-ips"},
                    description = "Allow scanning loopback/private/link-local IPs (authorized local/staging only).")
            boolean allowPrivateIps;
        }

        static final class CrawlGroup {
            @Option(names = "--crawl", description = "Enable bounded, strictly passive site crawling (robots.txt, sitemap.xml, HTML links).")
            boolean crawl;

            @Option(names = "--max-pages", defaultValue = "25",
                    description = "Maximum pages scanned when --crawl is enabled (1-200, default: ${DEFAULT-VALUE}).")
            int maxPages = CrawlConfig.DEFAULT_MAX_PAGES;

            @Option(names = "--max-depth", defaultValue = "2",
                    description = "Maximum link depth when --crawl is enabled (0-5, default: ${DEFAULT-VALUE}).")
            int maxDepth = CrawlConfig.DEFAULT_MAX_DEPTH;

            @Option(names = "--crawl-timeout-sec", defaultValue = "60",
                    description = "Global wall-clock crawl deadline in seconds (5-300, default: ${DEFAULT-VALUE}).")
            int crawlTimeoutSec = CrawlConfig.DEFAULT_TIMEOUT_SEC;

            @Option(names = "--ignore-robots",
                    description = "Ignore robots.txt Disallow rules when crawling (authorized owned sites only).")
            boolean ignoreRobots;
        }

        static final class OutputGroup {
            @Option(names = {"-f", "--format"}, defaultValue = "html,json",
                    description = "Comma-separated output formats: html,pdf,json,sarif (default: ${DEFAULT-VALUE}).")
            String formatsSpec = "html,json";

            @Option(names = {"-o", "--out"}, defaultValue = "./reports",
                    description = "Output directory for generated reports (default: ${DEFAULT-VALUE}).")
            Path outputDir = Path.of("./reports");

            @Option(names = "--open", description = "Open generated wireprism-report.html in default browser if available.")
            boolean openReport;
        }

        static final class NetworkGroup {
            @Option(names = "--method", defaultValue = "GET",
                    description = "Passive HTTP method: GET or HEAD (default: ${DEFAULT-VALUE}).")
            String method = "GET";

            @Option(names = {"-H", "--header"}, description = "Custom request header \"Name: Value\" (repeatable).")
            List<String> headers = new ArrayList<>();

            @Option(names = "--header-env", paramLabel = "NAME=ENV_VAR",
                    description = "Load custom request header value from environment variable at runtime (repeatable; value never logged).")
            List<String> headerEnvs = new ArrayList<>();

            @Option(names = "--ca-cert", description = "Optional path to PEM/X.509 CA certificate added to trust anchors.")
            Path caCertPath;

            @Option(names = "--threads", defaultValue = "4",
                    description = "Worker threads / max in-flight requests (1-64, default: ${DEFAULT-VALUE}).")
            int threads = 4;

            @Option(names = "--virtual-threads",
                    description = "Use Java 21 virtual threads bounded by --threads semaphore.")
            boolean virtualThreads;

            @Option(names = "--rate-limit-ms", defaultValue = "0",
                    description = "Minimum interval in ms between request starts (0-60000; 100ms polite default with --crawl if omitted).")
            long rateLimitMs = 0L;

            @Option(names = "--timeout-sec", defaultValue = "10",
                    description = "Connect and per-hop end-to-end timeout in seconds (1-120, default: ${DEFAULT-VALUE}).")
            int timeoutSec = 10;

            @Option(names = "--max-redirects", defaultValue = "3",
                    description = "Maximum manual scoped redirects per target (0-5, default: ${DEFAULT-VALUE}).")
            int maxRedirects = 3;

            @Option(names = "--max-body-kb", defaultValue = "2048",
                    description = "Maximum text response body size in KB (64-10240, default: ${DEFAULT-VALUE}).")
            int maxBodyKb = 2048;
        }

        static final class SecurityConfigGroup {
            @Option(names = {"-c", "--config"}, description = "Path to hardened wireprism.yaml config file (max 64 KiB).")
            Path configPath;

            @Option(names = {"-m", "--modules"}, defaultValue = "all",
                    description = "Comma-separated module IDs or 'all' (default: ${DEFAULT-VALUE}).")
            String modulesSpec = "all";

            @Option(names = "--baseline", paramLabel = "PATH",
                    description = "Previous WirePrism JSON report for diffing; --fail-on evaluates only NEW findings (max 16 MiB, no symlinks).")
            Path baselinePath;

            @Option(names = "--fail-on", defaultValue = "high",
                    description = "Exit 2 if findings meet/exceed: critical|high|medium|low|info|none (default: ${DEFAULT-VALUE}).")
            String failOnSpec = "high";
        }

        static final class DisplayGroup {
            @Option(names = "--quiet", description = "Suppress non-error console summary output.")
            boolean quiet;

            @Option(names = "--verbose", description = "Enable verbose sanitized progress and skip-scope sample output.")
            boolean verbose;
        }
    }

    @Command(
            name = "scan",
            mixinStandardHelpOptions = true,
            sortOptions = false,
            description = "Run a strictly passive security & policy audit against explicit URL(s), --targets-file, or -c wireprism.yaml.",
            footer = {
                    "",
                    "Examples:",
                    "  wireprism scan https://example.com/",
                    "  wireprism scan https://example.com/ --crawl --max-pages 50 -f html,pdf,json,sarif -o ./reports",
                    "  wireprism scan https://example.com/ --header-env Authorization=API_AUTH_HEADER",
                    "  wireprism scan http://127.0.0.1:8080/ --local --crawl --verbose --fail-on none",
                    "  wireprism scan -c wireprism.yaml --baseline prev-report.json --fail-on medium",
                    "",
                    "Exit Status:",
                    "  0  Clean scan below --fail-on (or --fail-on none)",
                    "  1  Configuration, scope, input, runtime error, or all targets failed/unreachable",
                    "  2  Completed scan with findings meeting or exceeding --fail-on threshold"
            }
    )
    static final class ScanCommand implements Callable<Integer> {
        @ParentCommand
        private WirePrismCli parent;

        @Parameters(arity = "0..*", paramLabel = "URL",
                description = "Target HTTP/HTTPS URL(s). Exact literal host[:port] is auto-pinned when no --allow-host or YAML allowHosts is provided.")
        private List<String> positionalUrls = new ArrayList<>();

        @Mixin
        private ScanOptions options = new ScanOptions();

        @Spec
        private CommandSpec spec;

        @Override
        public Integer call() {
            return runScan(
                    spec,
                    options,
                    positionalUrls,
                    true,
                    parent.moduleRegistry,
                    parent.envLookup,
                    spec.commandLine().getOut(),
                    spec.commandLine().getErr()
            );
        }
    }

    @Command(
            name = "init",
            mixinStandardHelpOptions = true,
            description = "Write a clean, commented starter wireprism.yaml configuration file.",
            footer = {
                    "",
                    "Examples:",
                    "  wireprism init",
                    "  wireprism init ./audit.yaml --force"
            }
    )
    static final class InitCommand implements Callable<Integer> {
        @Parameters(arity = "0..1", paramLabel = "PATH", defaultValue = "./wireprism.yaml",
                description = "Destination path for starter YAML config (default: ${DEFAULT-VALUE}).")
        private String rawPath;

        @Option(names = "--force", description = "Overwrite an existing regular file (never overwrites symlinks).")
        private boolean force;

        @Spec
        private CommandSpec spec;

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();
            try {
                if (rawPath == null || rawPath.isBlank() || rawPath.indexOf('\0') >= 0) {
                    throw new IllegalArgumentException("Invalid config output path.");
                }
                Path path = Path.of(rawPath).toAbsolutePath().normalize();
                if (Files.isSymbolicLink(path)) {
                    throw new IllegalArgumentException(
                            "Refusing to overwrite symlink path: " + Sanitizer.sanitizeForLog(rawPath));
                }
                if (Files.exists(path) && Files.isDirectory(path)) {
                    throw new IllegalArgumentException(
                            "Destination path is a directory: " + Sanitizer.sanitizeForLog(rawPath));
                }
                if (Files.exists(path) && !force) {
                    throw new IllegalArgumentException(
                            "File already exists: " + Sanitizer.sanitizeForLog(rawPath)
                                    + " (pass --force to overwrite).");
                }
                Path parentDir = path.getParent();
                if (parentDir != null) {
                    Files.createDirectories(parentDir);
                }
                String content = ConfigLoader.starterYaml();
                if (force && Files.exists(path)) {
                    Path tmp = Files.createTempFile(parentDir, path.getFileName().toString() + ".", ".tmp");
                    boolean moved = false;
                    try {
                        Files.writeString(tmp, content, StandardCharsets.UTF_8);
                        if (Files.isSymbolicLink(path)) {
                            throw new IllegalArgumentException("Refusing to overwrite symlink path.");
                        }
                        try {
                            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                        } catch (AtomicMoveNotSupportedException ex) {
                            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
                        }
                        moved = true;
                    } finally {
                        if (!moved) {
                            Files.deleteIfExists(tmp);
                        }
                    }
                } else {
                    Files.writeString(path, content, StandardCharsets.UTF_8,
                            StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                }
                out.println("Wrote starter config: " + Sanitizer.sanitizeForLog(path.toString()));
                out.println("Edit targets and allowHosts before scanning. Do NOT commit tokens or credentials.");
                out.flush();
                return EXIT_OK;
            } catch (IllegalArgumentException | IOException ex) {
                err.println("ERROR: " + Sanitizer.sanitizeForLog(ex.getMessage()));
                return EXIT_ERROR;
            }
        }
    }

    @Command(
            name = "ui",
            mixinStandardHelpOptions = true,
            description = "Start the hardened loopback-only local Web UI (127.0.0.1 only).",
            footer = {
                    "",
                    "Examples:",
                    "  wireprism ui",
                    "  wireprism ui --port 8787 --open --out ./reports/ui"
            }
    )
    static final class UiCommand implements Callable<Integer> {
        @Option(names = "--port", defaultValue = "8787",
                description = "Loopback port to bind (1024-65535, or 0 for ephemeral test port; default: ${DEFAULT-VALUE}).")
        private int port = WirePrismWebUiServer.DEFAULT_PORT;

        @Option(names = "--open", description = "Open the authenticated UI launch URL in the default browser if available.")
        private boolean openBrowser;

        @Option(names = {"-o", "--out"}, defaultValue = "./reports/ui",
                description = "Directory for per-run UI report artifacts (default: ${DEFAULT-VALUE}).")
        private Path outDir = Path.of("./reports/ui");

        @ParentCommand
        private WirePrismCli parent;

        @Spec
        private CommandSpec spec;

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();
            try (WirePrismWebUiServer server = new WirePrismWebUiServer(port, outDir, parent.moduleRegistry)) {
                server.start();
                String launchUrl = server.launchUrl();
                out.println(ScanReport.TOOL_NAME + " " + ScanReport.TOOL_VERSION + " — Local Web UI (loopback only)");
                out.println("Open: " + launchUrl);
                out.println("Press Ctrl+C to stop.");
                out.flush();

                if (openBrowser) {
                    openUriBestEffort(launchUrl, err);
                }

                CountDownLatch shutdownLatch = new CountDownLatch(1);
                Thread hook = new Thread(shutdownLatch::countDown, "wireprism-ui-shutdown");
                Runtime.getRuntime().addShutdownHook(hook);
                try {
                    shutdownLatch.await();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } finally {
                    try {
                        Runtime.getRuntime().removeShutdownHook(hook);
                    } catch (IllegalStateException ignored) {
                        // JVM shutdown already in progress.
                    }
                }
                return EXIT_OK;
            } catch (IllegalArgumentException | IOException ex) {
                err.println("ERROR: " + Sanitizer.sanitizeForLog(ex.getMessage()));
                return EXIT_ERROR;
            }
        }
    }

    @Command(
            name = "modules",
            mixinStandardHelpOptions = true,
            description = "List the 8 strictly passive audit modules and their honest scope.",
            footer = {
                    "",
                    "Examples:",
                    "  wireprism modules",
                    "  wireprism scan https://example.com/ -m headers,cookies,cors"
            }
    )
    static final class ModulesCommand implements Callable<Integer> {
        @ParentCommand
        private WirePrismCli parent;

        @Spec
        private CommandSpec spec;

        @Override
        public Integer call() {
            printModules(spec.commandLine().getOut(), parent.moduleRegistry);
            return EXIT_OK;
        }
    }

    @Command(
            name = "completion",
            mixinStandardHelpOptions = true,
            description = "Generate shell tab-completion script using Picocli AutoComplete (bash or zsh).",
            footer = {
                    "",
                    "Examples:",
                    "  source <(wireprism completion bash)",
                    "  source <(wireprism completion zsh)"
            }
    )
    static final class CompletionCommand implements Callable<Integer> {
        @Parameters(arity = "0..1", paramLabel = "SHELL", defaultValue = "bash",
                description = "Target shell: bash or zsh (default: ${DEFAULT-VALUE}).")
        private String shell;

        @Spec
        private CommandSpec spec;

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();
            String normalized = shell == null ? "bash" : shell.trim().toLowerCase(Locale.ROOT);
            if (!"bash".equals(normalized) && !"zsh".equals(normalized)) {
                err.println("ERROR: Unsupported shell '" + Sanitizer.sanitizeForLog(shell)
                        + "'. Allowed values: bash, zsh.");
                return EXIT_ERROR;
            }
            CommandLine root = spec.parent() != null ? spec.parent().commandLine() : spec.commandLine();
            if ("zsh".equals(normalized)) {
                out.println("autoload -U +X bashcompinit && bashcompinit");
            }
            out.print(AutoComplete.bash("wireprism", root));
            out.flush();
            return EXIT_OK;
        }
    }

    private static int runScan(
            CommandSpec spec,
            ScanOptions opts,
            List<String> positionalUrls,
            boolean isScanSubcommand,
            ModuleRegistry moduleRegistry,
            Function<String, String> envLookup,
            PrintWriter out,
            PrintWriter err
    ) {
        Path resolvedOutDir = null;
        try {
            ConfigLoader.LoadedConfig yaml = opts.securityGroup.configPath != null
                    ? ConfigLoader.load(opts.securityGroup.configPath) : null;

            boolean verbose = isMatched(spec, "--verbose")
                    ? opts.displayGroup.verbose
                    : (yaml != null && Boolean.TRUE.equals(yaml.verbose()));
            boolean quiet = isMatched(spec, "--quiet")
                    ? opts.displayGroup.quiet
                    : (yaml != null && Boolean.TRUE.equals(yaml.quiet()));
            if (verbose && quiet) {
                throw new IllegalArgumentException("--verbose and --quiet cannot be used together.");
            }

            List<String> cliTargets = new ArrayList<>();
            if (positionalUrls != null) {
                cliTargets.addAll(positionalUrls);
            }
            if (opts.targetScope.targets != null) {
                cliTargets.addAll(opts.targetScope.targets);
            }

            List<String> effectiveTargets = new ArrayList<>(cliTargets);
            boolean hasYamlTargets = yaml != null && yaml.targets() != null && !yaml.targets().isEmpty();
            if (effectiveTargets.isEmpty() && hasYamlTargets) {
                effectiveTargets.addAll(yaml.targets());
            }

            boolean allowPrivateIps = (isMatched(spec, "--allow-private-ips") || isMatched(spec, "--local"))
                    ? opts.targetScope.allowPrivateIps
                    : (yaml != null && Boolean.TRUE.equals(yaml.allowPrivateIps()));
            boolean includeWww = isMatched(spec, "--include-www")
                    ? opts.targetScope.includeWww
                    : (yaml != null && Boolean.TRUE.equals(yaml.includeWww()));

            List<String> explicitAllowHosts = new ArrayList<>();
            if (opts.targetScope.allowHosts != null && !opts.targetScope.allowHosts.isEmpty()) {
                explicitAllowHosts.addAll(opts.targetScope.allowHosts);
            } else if (yaml != null && yaml.allowHosts() != null && !yaml.allowHosts().isEmpty()) {
                explicitAllowHosts.addAll(yaml.allowHosts());
            }

            List<String> effectiveAllowHosts;
            boolean autoPinned = false;
            if (!explicitAllowHosts.isEmpty()) {
                effectiveAllowHosts = new ArrayList<>(explicitAllowHosts);
            } else if (isScanSubcommand && opts.targetScope.targetsFile == null && !cliTargets.isEmpty()
                    && (effectiveTargets.size() == cliTargets.size())) {
                effectiveAllowHosts = derivePinnedAllowHosts(cliTargets);
                autoPinned = true;
            } else {
                throw new IllegalArgumentException(
                        "--allow-host is required (fail-closed scope guard). Example: --allow-host example.com");
            }

            if (includeWww) {
                effectiveAllowHosts = expandWwwAllowHosts(effectiveAllowHosts);
            }

            String methodSpec = isMatched(spec, "--method")
                    ? opts.networkGroup.method
                    : (yaml != null && yaml.method() != null ? yaml.method() : "GET");
            HttpMethod httpMethod = HttpMethod.parse(methodSpec);

            String failOnSpec = isMatched(spec, "--fail-on")
                    ? opts.securityGroup.failOnSpec
                    : (yaml != null && yaml.failOn() != null ? yaml.failOn() : "high");
            Severity failOn = parseFailOn(failOnSpec);

            String formatsSpec = isMatched(spec, "--format")
                    ? opts.outputGroup.formatsSpec
                    : (yaml != null && yaml.formatsSpec() != null ? yaml.formatsSpec() : "html,json");
            Set<ReportFormat> formats = parseFormats(formatsSpec);

            String modulesSpec = isMatched(spec, "--modules")
                    ? opts.securityGroup.modulesSpec
                    : (yaml != null && yaml.modulesSpec() != null ? yaml.modulesSpec() : "all");
            List<VulnerabilityModule> selectedModules = moduleRegistry.select(modulesSpec);

            Map<String, String> validatedHeaders = mergeAndValidateHeaders(
                    yaml != null ? yaml.headers() : null,
                    yaml != null ? yaml.headerEnv() : null,
                    opts.networkGroup.headers,
                    opts.networkGroup.headerEnvs,
                    envLookup
            );

            Path effectiveBaselinePath = opts.securityGroup.baselinePath;
            if (effectiveBaselinePath == null && yaml != null && yaml.baseline() != null) {
                effectiveBaselinePath = Path.of(yaml.baseline());
            }
            BaselineLoader.LoadedBaseline loadedBaseline = effectiveBaselinePath != null
                    ? BaselineLoader.load(effectiveBaselinePath)
                    : null;

            Path effectiveCaCert = opts.networkGroup.caCertPath;
            if (effectiveCaCert == null && yaml != null && yaml.caCert() != null) {
                effectiveCaCert = Path.of(yaml.caCert());
            }
            if (effectiveCaCert != null) {
                effectiveCaCert = Sanitizer.validateInputFile(effectiveCaCert);
            }

            ConfigLoader.CrawlSettings yamlCrawl = yaml != null ? yaml.crawl() : null;
            boolean crawlEnabled = isMatched(spec, "--crawl")
                    ? opts.crawlGroup.crawl
                    : (yamlCrawl != null && Boolean.TRUE.equals(yamlCrawl.enabled()));
            int maxPages = isMatched(spec, "--max-pages")
                    ? opts.crawlGroup.maxPages
                    : (yamlCrawl != null && yamlCrawl.maxPages() != null
                    ? yamlCrawl.maxPages() : CrawlConfig.DEFAULT_MAX_PAGES);
            int maxDepth = isMatched(spec, "--max-depth")
                    ? opts.crawlGroup.maxDepth
                    : (yamlCrawl != null && yamlCrawl.maxDepth() != null
                    ? yamlCrawl.maxDepth() : CrawlConfig.DEFAULT_MAX_DEPTH);
            int crawlTimeoutSec = isMatched(spec, "--crawl-timeout-sec")
                    ? opts.crawlGroup.crawlTimeoutSec
                    : (yamlCrawl != null && yamlCrawl.timeoutSec() != null
                    ? yamlCrawl.timeoutSec() : CrawlConfig.DEFAULT_TIMEOUT_SEC);
            boolean respectRobots = isMatched(spec, "--ignore-robots")
                    ? !opts.crawlGroup.ignoreRobots
                    : (yamlCrawl == null || yamlCrawl.respectRobots() == null || yamlCrawl.respectRobots());
            CrawlConfig crawlConfig = new CrawlConfig(crawlEnabled, maxPages, maxDepth, crawlTimeoutSec, respectRobots);

            int threads = isMatched(spec, "--threads")
                    ? opts.networkGroup.threads
                    : (yaml != null && yaml.threads() != null ? yaml.threads() : 4);
            boolean virtualThreads = isMatched(spec, "--virtual-threads")
                    ? opts.networkGroup.virtualThreads
                    : (yaml != null && Boolean.TRUE.equals(yaml.virtualThreads()));
            long rateLimitMs;
            if (isMatched(spec, "--rate-limit-ms")) {
                rateLimitMs = opts.networkGroup.rateLimitMs;
            } else if (yaml != null && yaml.rateLimitMs() != null) {
                rateLimitMs = yaml.rateLimitMs();
            } else if (crawlEnabled) {
                rateLimitMs = CrawlConfig.DEFAULT_CRAWL_RATE_LIMIT_MS;
            } else {
                rateLimitMs = 0L;
            }
            int timeoutSec = isMatched(spec, "--timeout-sec")
                    ? opts.networkGroup.timeoutSec
                    : (yaml != null && yaml.timeoutSec() != null ? yaml.timeoutSec() : 10);
            int maxRedirects = isMatched(spec, "--max-redirects")
                    ? opts.networkGroup.maxRedirects
                    : (yaml != null && yaml.maxRedirects() != null ? yaml.maxRedirects() : 3);
            int maxBodyKb = isMatched(spec, "--max-body-kb")
                    ? opts.networkGroup.maxBodyKb
                    : (yaml != null && yaml.maxBodyKb() != null ? yaml.maxBodyKb() : 2048);

            validateNumericBounds(threads, rateLimitMs, timeoutSec, maxRedirects, maxBodyKb);

            if (crawlEnabled && httpMethod == HttpMethod.HEAD) {
                throw new IllegalArgumentException(
                        "--crawl cannot be combined with --method HEAD (HEAD responses return no body or links).");
            }

            Path rawOutDir = isMatched(spec, "--out")
                    ? opts.outputGroup.outputDir
                    : (yaml != null && yaml.out() != null ? Path.of(yaml.out()) : Path.of("./reports"));

            ScopeValidator scopeValidator = new ScopeValidator(effectiveAllowHosts, allowPrivateIps);
            List<TargetEndpoint> loadedTargets = TargetLoader.loadTargets(
                    effectiveTargets, opts.targetScope.targetsFile, scopeValidator);
            Path canonicalOutDir = Sanitizer.validateAndPrepareOutputDir(rawOutDir);
            resolvedOutDir = canonicalOutDir;

            if (autoPinned && !quiet) {
                out.println("Scope pinned to: " + String.join(", ", effectiveAllowHosts)
                        + " (external redirects disabled)");
            }

            List<String> enabledIds = selectedModules.stream().map(VulnerabilityModule::id).toList();
            ScanConfig config = new ScanConfig(
                    loadedTargets,
                    effectiveAllowHosts,
                    allowPrivateIps,
                    effectiveCaCert,
                    httpMethod,
                    validatedHeaders,
                    enabledIds,
                    threads,
                    virtualThreads,
                    rateLimitMs,
                    timeoutSec,
                    maxRedirects,
                    maxBodyKb,
                    formats,
                    canonicalOutDir,
                    failOn,
                    verbose,
                    quiet,
                    crawlConfig,
                    includeWww
            );

            ScanReport report;
            try (HttpClientService httpClient = new JdkHttpClientService(
                    scopeValidator, effectiveCaCert, config.timeoutSec(), config.maxRedirects(), config.maxBodyKb())) {
                ScanEngine engine = new ScanEngine(httpClient, selectedModules, config, scopeValidator);
                report = engine.execute();
            }

            if (loadedBaseline != null) {
                report = BaselineLoader.applyBaseline(loadedBaseline, report);
            }

            List<Path> generatedFiles = writeReports(report, formats, canonicalOutDir);
            if (!quiet) {
                printSummary(out, report, generatedFiles, verbose);
                if (opts.outputGroup.openReport && formats.contains(ReportFormat.HTML)) {
                    Path htmlPath = Sanitizer.safeReportFile(canonicalOutDir, ReportFormat.HTML);
                    if (Files.isRegularFile(htmlPath)) {
                        openLocalReportBestEffort(htmlPath, err);
                    }
                }
            }

            if (report.summary().targetsRequested() > 0 && report.summary().targetsSucceeded() == 0) {
                err.println("ERROR: All targets failed to scan (" + report.summary().targetsFailed()
                        + " failed). Returning exit code 1 rather than reporting a false clean result.");
                return EXIT_ERROR;
            }

            if (failOn != null && hasThresholdMatch(report.findings(), failOn, report.baselineDiff())) {
                return EXIT_FINDINGS;
            }
            return EXIT_OK;
        } catch (IllegalArgumentException | ScopeViolationException ex) {
            err.println("ERROR: " + Sanitizer.sanitizeForLog(ex.getMessage()));
            return EXIT_ERROR;
        } catch (AccessDeniedException ex) {
            Path targetDir = resolvedOutDir;
            if (targetDir == null && ex.getFile() != null && !ex.getFile().isBlank()) {
                Path failedPath = Path.of(ex.getFile());
                targetDir = failedPath.getParent() != null ? failedPath.getParent() : failedPath;
            }
            String displayDir = targetDir != null
                    ? Sanitizer.sanitizeForLog(targetDir.toString())
                    : "<output directory>";
            err.println("ERROR: Permission denied writing reports to '" + displayDir
                    + "'. Ensure the directory is writable by the current user "
                    + "(on rootless Podman, add --userns=keep-id:uid=10001,gid=10001 and mount with :Z on SELinux hosts).");
            return EXIT_ERROR;
        } catch (Exception ex) {
            err.println("ERROR: Unexpected failure: " + Sanitizer.sanitizeForLog(ex.getMessage()));
            return EXIT_ERROR;
        }
    }

    private static boolean isMatched(CommandSpec spec, String optionName) {
        CommandLine.ParseResult pr = spec.commandLine().getParseResult();
        if (pr == null) {
            return false;
        }
        if (pr.hasMatchedOption(optionName)) {
            return true;
        }
        CommandLine.ParseResult sub = pr.subcommand();
        return sub != null && sub.hasMatchedOption(optionName);
    }

    private static List<String> derivePinnedAllowHosts(List<String> cliTargets) {
        Set<String> pinned = new LinkedHashSet<>();
        for (String raw : cliTargets) {
            URI normalized = ScopeValidator.normalizeAndValidateUri(raw);
            String host = ScopeValidator.normalizeHost(normalized.getHost());
            int port = normalized.getPort();
            String displayHost = host.contains(":") ? "[" + host + "]" : host;
            pinned.add(port == -1 ? displayHost : displayHost + ":" + port);
        }
        return new ArrayList<>(pinned);
    }

    private static List<String> expandWwwAllowHosts(List<String> allowHosts) {
        Set<String> expanded = new LinkedHashSet<>();
        for (ScopeValidator.AllowedHost allowed : ScopeValidator.parseAllowHosts(allowHosts)) {
            expanded.add(allowed.toString());
            if (SiteCrawler.isPublicDnsHostForWww(allowed.normalizedHost())) {
                String www = "www." + allowed.normalizedHost();
                expanded.add(allowed.port() == null ? www : www + ":" + allowed.port());
            }
        }
        return new ArrayList<>(expanded);
    }

    static Map<String, String> mergeAndValidateHeaders(
            Map<String, String> yamlHeaders,
            Map<String, String> yamlHeaderEnv,
            List<String> cliHeaders,
            List<String> cliHeaderEnvs,
            Function<String, String> envLookup
    ) {
        Map<String, String> merged = new LinkedHashMap<>();
        Set<String> seenLower = new HashSet<>();
        if (yamlHeaders != null) {
            for (Map.Entry<String, String> entry : yamlHeaders.entrySet()) {
                Map.Entry<String, String> valid = Sanitizer.validateHeaderEntry(entry.getKey(), entry.getValue());
                String lower = valid.getKey().toLowerCase(Locale.ROOT);
                if (!seenLower.add(lower)) {
                    throw new IllegalArgumentException(
                            "Duplicate custom header '" + Sanitizer.sanitizeForLog(valid.getKey())
                                    + "' (header names are case-insensitive).");
                }
                merged.put(valid.getKey(), valid.getValue());
            }
        }
        if (yamlHeaderEnv != null) {
            for (Map.Entry<String, String> entry : yamlHeaderEnv.entrySet()) {
                Map.Entry<String, String> resolved = Sanitizer.resolveHeaderFromEnv(
                        entry.getKey(), entry.getValue(), envLookup);
                String lower = resolved.getKey().toLowerCase(Locale.ROOT);
                if (!seenLower.add(lower)) {
                    throw new IllegalArgumentException(
                            "Duplicate custom header '" + Sanitizer.sanitizeForLog(resolved.getKey())
                                    + "' across headers/headerEnv (header names are case-insensitive).");
                }
                merged.put(resolved.getKey(), resolved.getValue());
            }
        }
        if (cliHeaders != null) {
            for (String raw : cliHeaders) {
                Map.Entry<String, String> entry = Sanitizer.validateCustomHeader(raw);
                String lower = entry.getKey().toLowerCase(Locale.ROOT);
                if (!seenLower.add(lower)) {
                    throw new IllegalArgumentException(
                            "Duplicate custom header '" + Sanitizer.sanitizeForLog(entry.getKey())
                                    + "' (header names are case-insensitive).");
                }
                merged.put(entry.getKey(), entry.getValue());
            }
        }
        if (cliHeaderEnvs != null) {
            for (String raw : cliHeaderEnvs) {
                Map.Entry<String, String> spec = Sanitizer.parseHeaderEnvSpec(raw);
                String lower = spec.getKey().toLowerCase(Locale.ROOT);
                if (!seenLower.add(lower)) {
                    throw new IllegalArgumentException(
                            "Duplicate custom header '" + Sanitizer.sanitizeForLog(spec.getKey())
                                    + "' across --header/--header-env (header names are case-insensitive).");
                }
                Map.Entry<String, String> resolved = Sanitizer.resolveHeaderFromEnv(
                        spec.getKey(), spec.getValue(), envLookup);
                merged.put(resolved.getKey(), resolved.getValue());
            }
        }
        return merged;
    }

    private static void printQuickStart(PrintWriter out) {
        out.println(ScanReport.TOOL_NAME + " v" + ScanReport.TOOL_VERSION
                + " — Strictly passive DevSecOps Web Security & Policy Auditor");
        out.println("  wireprism scan https://example.com/                    Single-URL audit (auto-pins exact host)");
        out.println("  wireprism scan https://example.com/ --crawl            Bounded passive crawl (robots/sitemap/links)");
        out.println("  wireprism scan -c wireprism.yaml                       Scan from hardened YAML config");
        out.println("  wireprism init                                         Create starter ./wireprism.yaml");
        out.println("  wireprism ui                                           Launch loopback-only Web UI (127.0.0.1:8787)");
        out.println("  wireprism modules                                      List the 8 passive audit modules");
        out.println("  wireprism completion bash                              Generate bash/zsh tab completion");
        out.println("Help: 'wireprism --help' | 'wireprism scan --help' | 'man wireprism'");
        out.flush();
    }

    private static void printModules(PrintWriter out, ModuleRegistry moduleRegistry) {
        out.println(ScanReport.TOOL_NAME + " " + ScanReport.TOOL_VERSION + " — Available Passive Audit Modules");
        out.println("All modules operate strictly passively on a single GET/HEAD baseline response.");
        out.println();
        for (VulnerabilityModule module : moduleRegistry.allModules()) {
            out.printf("  %-14s %s%n", module.id(), module.name());
            out.printf("                 %s%n", module.description());
        }
        out.flush();
    }

    private static Severity parseFailOn(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("--fail-on must not be blank.");
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        if ("none".equals(lower)) {
            return null;
        }
        return Severity.parse(lower);
    }

    private static Set<ReportFormat> parseFormats(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("--format must not be blank.");
        }
        Set<ReportFormat> result = EnumSet.noneOf(ReportFormat.class);
        for (String token : raw.split(",", -1)) {
            result.add(ReportFormat.parse(token));
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException("At least one valid report format is required.");
        }
        return result;
    }

    private static void validateNumericBounds(
            int threads,
            long rateLimitMs,
            int timeoutSec,
            int maxRedirects,
            int maxBodyKb
    ) {
        if (threads < ScanConfig.MIN_THREADS || threads > ScanConfig.MAX_THREADS) {
            throw new IllegalArgumentException(
                    "--threads must be between " + ScanConfig.MIN_THREADS + " and " + ScanConfig.MAX_THREADS + ".");
        }
        if (rateLimitMs < ScanConfig.MIN_RATE_LIMIT_MS || rateLimitMs > ScanConfig.MAX_RATE_LIMIT_MS) {
            throw new IllegalArgumentException(
                    "--rate-limit-ms must be between " + ScanConfig.MIN_RATE_LIMIT_MS + " and " + ScanConfig.MAX_RATE_LIMIT_MS + ".");
        }
        if (timeoutSec < ScanConfig.MIN_TIMEOUT_SEC || timeoutSec > ScanConfig.MAX_TIMEOUT_SEC) {
            throw new IllegalArgumentException(
                    "--timeout-sec must be between " + ScanConfig.MIN_TIMEOUT_SEC + " and " + ScanConfig.MAX_TIMEOUT_SEC + ".");
        }
        if (maxRedirects < ScanConfig.MIN_REDIRECTS || maxRedirects > ScanConfig.MAX_REDIRECTS) {
            throw new IllegalArgumentException(
                    "--max-redirects must be between " + ScanConfig.MIN_REDIRECTS + " and " + ScanConfig.MAX_REDIRECTS + ".");
        }
        if (maxBodyKb < ScanConfig.MIN_BODY_KB || maxBodyKb > ScanConfig.MAX_BODY_KB) {
            throw new IllegalArgumentException(
                    "--max-body-kb must be between " + ScanConfig.MIN_BODY_KB + " and " + ScanConfig.MAX_BODY_KB + ".");
        }
    }

    private static List<Path> writeReports(ScanReport report, Set<ReportFormat> formats, Path outDir) throws Exception {
        Map<ReportFormat, ReportGenerator> generators = new EnumMap<>(ReportFormat.class);
        generators.put(ReportFormat.HTML, new HtmlReportGenerator());
        generators.put(ReportFormat.PDF, new PdfReportGenerator());
        generators.put(ReportFormat.JSON, new JsonReportGenerator());
        generators.put(ReportFormat.SARIF, new SarifReportGenerator());

        List<Path> created = new ArrayList<>();
        for (ReportFormat format : ReportFormat.values()) {
            if (formats.contains(format)) {
                created.add(generators.get(format).generate(report, outDir));
            }
        }
        return created;
    }

    private static void printSummary(PrintWriter out, ScanReport report, List<Path> generatedFiles, boolean verbose) {
        out.println(ScanReport.TOOL_NAME + " " + ScanReport.TOOL_VERSION + " — Passive Scan Summary");
        out.println("  Mode:      " + report.scanMode());
        out.println("  Targets:   " + report.summary().targetsSucceeded() + "/" + report.summary().targetsRequested()
                + " succeeded (" + report.summary().targetsFailed() + " failed)");
        out.println("  Findings:  " + report.summary().totalFindings()
                + " across " + report.groupedFindings().size() + " grouped rules"
                + " (CRITICAL=" + report.summary().countsBySeverity().get(Severity.CRITICAL)
                + ", HIGH=" + report.summary().countsBySeverity().get(Severity.HIGH)
                + ", MEDIUM=" + report.summary().countsBySeverity().get(Severity.MEDIUM)
                + ", LOW=" + report.summary().countsBySeverity().get(Severity.LOW)
                + ", INFO=" + report.summary().countsBySeverity().get(Severity.INFO) + ")");
        out.println("  Warnings:  " + report.summary().moduleWarnings());
        out.println("  Duration:  " + report.summary().durationMs() + " ms");

        BaselineDiff baseline = report.baselineDiff();
        if (baseline != null && baseline.enabled()) {
            out.println("  Baseline:  new=" + baseline.newCount()
                    + ", existing=" + baseline.existingCount()
                    + ", resolved=" + baseline.resolvedCount()
                    + " (" + Sanitizer.stripControlAndAnsi(baseline.baselinePath() == null ? "baseline.json" : baseline.baselinePath())
                    + (baseline.targetSetChanged() ? "; target set changed" : "") + ")");
        }

        CrawlStats crawl = report.crawlStats();
        if (crawl.enabled()) {
            out.println("  Crawl:     discovered=" + crawl.pagesDiscovered()
                    + ", scanned=" + crawl.pagesScanned()
                    + ", failed=" + crawl.pagesFailed()
                    + ", sitemap=" + crawl.sitemapUrlsFound()
                    + ", maxDepth=" + crawl.maxDepthReached()
                    + ", timedOut=" + crawl.timedOut()
                    + " (skipped: robots=" + crawl.skippedByRobots()
                    + ", safety=" + crawl.skippedBySafetyFilter()
                    + ", asset=" + crawl.skippedByAssetFilter()
                    + ", queryCap=" + crawl.skippedByQueryCap()
                    + ", scope=" + crawl.skippedByScope()
                    + ", cap=" + crawl.skippedByCap() + ")");
            if (crawl.authGateDetected()) {
                String gateUrl = (crawl.authGateUrl() == null || crawl.authGateUrl().isBlank())
                        ? "login route" : Sanitizer.stripControlAndAnsi(crawl.authGateUrl());
                out.println("  Note: Crawl landed on login page (" + gateUrl
                        + "); authenticated pages were not discovered or audited.");
            }
            if (crawl.jsShellDetected()) {
                out.println("  " + ReportContextSupport.JS_SHELL_NOTICE);
            }
            if (verbose && crawl.skippedByScope() > 0 && !crawl.skippedScopeSample().isEmpty()) {
                int sampleSize = crawl.skippedScopeSample().size();
                boolean capped = sampleSize >= CrawlStats.MAX_SKIPPED_SCOPE_SAMPLE
                        && crawl.skippedByScope() > sampleSize;
                out.println("  Skip Scope: " + sampleSize + " unique origin+path"
                        + (capped ? " sampled (cap reached; " : " (")
                        + crawl.skippedByScope() + " skipped link occurrences): "
                        + String.join(", ", crawl.skippedScopeSample()));
            }
            for (CrawlStats.BodyCluster cluster : crawl.identicalBodyClusters()) {
                ReportContextSupport.ClusterView cv = ReportContextSupport.describeBodyCluster(cluster);
                String pathsPart = cv.pdfPathsNote().isEmpty() ? "" : " " + cv.pdfPathsNote();
                out.println("  SPA Note:  " + cv.notice() + pathsPart
                        + " (hash=" + cv.hashPrefix() + ")");
            }
        }

        for (var err : report.errors()) {
            out.println("  Target Error: " + Sanitizer.sanitizeUrl(err.targetUrl()) + " — " + Sanitizer.sanitizeForLog(err.reason()));
        }
        for (var warn : report.warnings()) {
            out.println("  Module Warning: [" + Sanitizer.sanitizeForLog(warn.moduleId()) + "] "
                    + Sanitizer.sanitizeUrl(warn.targetUrl()) + " — " + Sanitizer.sanitizeForLog(warn.message()));
        }
        for (Path file : generatedFiles) {
            out.println("  Report:    " + Sanitizer.sanitizeForLog(file.toString()));
        }
        out.flush();
    }

    private static void openLocalReportBestEffort(Path htmlPath, PrintWriter err) {
        if (GraphicsEnvironment.isHeadless()) {
            err.println("WARNING: Skipping --open in headless environment.");
            return;
        }
        try {
            Path canonical = htmlPath.toRealPath();
            String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            if (os.contains("linux") || os.contains("nix")) {
                new ProcessBuilder("xdg-open", canonical.toString())
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                return;
            }
            if (os.contains("mac")) {
                new ProcessBuilder("open", canonical.toString())
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                return;
            }
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(canonical.toUri());
                return;
            }
            err.println("WARNING: Could not open report automatically (no supported launcher found).");
        } catch (IOException | UnsupportedOperationException | SecurityException ex) {
            err.println("WARNING: Could not open report automatically: " + Sanitizer.sanitizeForLog(ex.getMessage()));
        }
    }

    private static void openUriBestEffort(String url, PrintWriter err) {
        if (GraphicsEnvironment.isHeadless()) {
            err.println("WARNING: Skipping --open in headless environment.");
            return;
        }
        try {
            String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            if (os.contains("linux") || os.contains("nix")) {
                new ProcessBuilder("xdg-open", url)
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                return;
            }
            if (os.contains("mac")) {
                new ProcessBuilder("open", url)
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                return;
            }
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(url));
                return;
            }
            err.println("WARNING: Could not open browser automatically (no supported launcher found).");
        } catch (IOException | UnsupportedOperationException | SecurityException ex) {
            err.println("WARNING: Could not open browser automatically: " + Sanitizer.sanitizeForLog(ex.getMessage()));
        }
    }

    private static boolean hasThresholdMatch(List<Finding> findings, Severity threshold, BaselineDiff baselineDiff) {
        boolean gateNewOnly = baselineDiff != null && baselineDiff.enabled();
        for (Finding finding : findings) {
            if (gateNewOnly && !baselineDiff.isNew(finding)) {
                continue;
            }
            if (finding.severity().meetsOrExceeds(threshold)) {
                return true;
            }
        }
        return false;
    }
}

"use strict";

(function () {
    const state = {
        token: null,
        meta: null,
        currentScanId: null,
        currentReport: null,
        currentFormats: [],
        viewMode: "grouped",
        severityFilter: "ALL",
        searchQuery: ""
    };

    const SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    const ALLOWED_FORMATS = new Set(["html", "pdf", "json", "sarif"]);

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }
        return node;
    }

    function clear(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function extractTokenFromHash() {
        const hash = window.location.hash || "";
        const match = /^#token=([A-Za-z0-9_-]{20,200})$/.exec(hash);
        if (match) {
            state.token = match[1];
            if (window.history && typeof window.history.replaceState === "function") {
                window.history.replaceState(null, "", window.location.pathname + window.location.search);
            }
        }
    }

    function showError(msg) {
        const banner = document.getElementById("error-banner");
        if (!msg) {
            banner.classList.add("hidden");
            banner.textContent = "";
            return;
        }
        banner.textContent = msg;
        banner.classList.remove("hidden");
    }

    async function apiFetch(path, options) {
        if (!state.token) {
            throw new Error("Missing session token. Open the exact #token URL printed by wireprism ui.");
        }
        const opts = Object.assign({}, options || {});
        const headers = new Headers(opts.headers || {});
        headers.set("X-WirePrism-Token", state.token);
        opts.headers = headers;
        const resp = await fetch(path, opts);
        if (!resp.ok) {
            let errText = "HTTP " + resp.status;
            try {
                const body = await resp.json();
                if (body && body.error) {
                    errText = body.error;
                }
            } catch (_ignored) {
                // Keep HTTP status message.
            }
            throw new Error(errText);
        }
        return resp;
    }

    async function downloadReport(scanId, format) {
        if (!ALLOWED_FORMATS.has(format)) {
            showError("Download blocked: unsupported format.");
            return;
        }
        try {
            showError("");
            const resp = await apiFetch("/api/runs/" + encodeURIComponent(scanId) + "/report/" + encodeURIComponent(format));
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            link.href = url;
            link.download = "wireprism-report." + format;
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            window.setTimeout(function () {
                URL.revokeObjectURL(url);
            }, 5000);
        } catch (err) {
            showError("Download failed: " + err.message);
        }
    }

    function shellQuote(raw) {
        const clean = String(raw === null || raw === undefined ? "" : raw).replace(/[\r\n\0]/g, "");
        return "'" + clean.replace(/'/g, "'\\''") + "'";
    }

    function parseStrictInt(rawValue, label, minVal, maxVal) {
        const trimmed = String(rawValue === null || rawValue === undefined ? "" : rawValue).trim();
        if (!/^-?\d+$/.test(trimmed)) {
            throw new Error(label + " must be a whole integer between " + minVal + " and " + maxVal + ".");
        }
        const n = Number(trimmed);
        if (!Number.isSafeInteger(n) || n < minVal || n > maxVal) {
            throw new Error(label + " must be between " + minVal + " and " + maxVal + ".");
        }
        return n;
    }

    function parseOptionalStrictInt(rawValue, label, minVal, maxVal) {
        const trimmed = String(rawValue === null || rawValue === undefined ? "" : rawValue).trim();
        if (!trimmed) {
            return null;
        }
        return parseStrictInt(trimmed, label, minVal, maxVal);
    }

    function readFormValuesForPreview() {
        const targets = document.getElementById("targets-input").value
            .split(/\r?\n/)
            .map(function (s) { return s.replace(/[\r\n\0]/g, "").trim(); })
            .filter(Boolean);
        const allowHosts = document.getElementById("allow-hosts-input").value
            .split(",")
            .map(function (s) { return s.replace(/[\r\n\0]/g, "").trim(); })
            .filter(Boolean);
        const modules = Array.from(document.querySelectorAll("input[name='modules']:checked"))
            .map(function (cb) { return cb.value; });
        const formats = Array.from(document.querySelectorAll("input[name='formats']:checked"))
            .map(function (cb) { return cb.value; });
        const totalModules = document.querySelectorAll("input[name='modules']").length;
        return {
            targets: targets,
            allowHosts: allowHosts,
            method: document.getElementById("method-select").value,
            failOn: document.getElementById("fail-on-select").value,
            crawlEnabled: document.getElementById("crawl-enabled").checked,
            maxPages: document.getElementById("crawl-max-pages").value.trim(),
            maxDepth: document.getElementById("crawl-max-depth").value.trim(),
            crawlTimeoutSec: document.getElementById("crawl-timeout-sec").value.trim(),
            respectRobots: document.getElementById("crawl-respect-robots").checked,
            rateLimitMs: document.getElementById("rate-limit-ms").value.trim(),
            timeoutSec: document.getElementById("timeout-sec").value.trim(),
            maxRedirects: document.getElementById("max-redirects").value.trim(),
            threads: document.getElementById("threads-input").value.trim(),
            includeWww: document.getElementById("include-www").checked,
            allowPrivate: document.getElementById("allow-private").checked,
            modules: modules,
            totalModules: totalModules,
            formats: formats
        };
    }

    function updateCliPreview() {
        const preview = document.getElementById("cli-preview");
        if (!preview) {
            return;
        }
        const v = readFormValuesForPreview();
        const parts = ["wireprism", "scan"];
        if (v.targets.length > 0) {
            v.targets.forEach(function (u) { parts.push(shellQuote(u)); });
        } else {
            parts.push("'https://example.com/'");
        }
        if (v.crawlEnabled) {
            parts.push("--crawl");
            if (v.maxPages && v.maxPages !== "25") {
                parts.push("--max-pages", shellQuote(v.maxPages));
            }
            if (v.maxDepth && v.maxDepth !== "2") {
                parts.push("--max-depth", shellQuote(v.maxDepth));
            }
            if (v.crawlTimeoutSec && v.crawlTimeoutSec !== "60") {
                parts.push("--crawl-timeout-sec", shellQuote(v.crawlTimeoutSec));
            }
            if (!v.respectRobots) {
                parts.push("--ignore-robots");
            }
        }
        if (v.rateLimitMs !== "") {
            parts.push("--rate-limit-ms", shellQuote(v.rateLimitMs));
        }
        v.allowHosts.forEach(function (h) {
            parts.push("--allow-host", shellQuote(h));
        });
        if (v.includeWww) {
            parts.push("--include-www");
        }
        if (v.allowPrivate) {
            parts.push("--local");
        }
        if (v.method && v.method !== "GET") {
            parts.push("--method", shellQuote(v.method));
        }
        if (v.modules.length > 0 && v.totalModules > 0 && v.modules.length < v.totalModules) {
            parts.push("-m", shellQuote(v.modules.join(",")));
        }
        if (v.formats.length > 0) {
            parts.push("-f", shellQuote(v.formats.join(",")));
        }
        if (v.failOn && v.failOn !== "high") {
            parts.push("--fail-on", shellQuote(v.failOn));
        }
        if (v.timeoutSec && v.timeoutSec !== "10") {
            parts.push("--timeout-sec", shellQuote(v.timeoutSec));
        }
        if (v.maxRedirects && v.maxRedirects !== "3") {
            parts.push("--max-redirects", shellQuote(v.maxRedirects));
        }
        if (v.threads && v.threads !== "4") {
            parts.push("--threads", shellQuote(v.threads));
        }
        preview.textContent = parts.join(" ");
    }

    function renderMeta(meta) {
        state.meta = meta;
        const badge = document.getElementById("version-badge");
        badge.textContent = "v" + meta.toolVersion;

        const modBox = document.getElementById("modules-container");
        clear(modBox);
        meta.modules.forEach(function (mod) {
            const label = el("label", "checkbox-label");
            const input = document.createElement("input");
            input.type = "checkbox";
            input.name = "modules";
            input.value = mod.id;
            input.checked = true;
            input.addEventListener("change", updateCliPreview);
            label.title = mod.description;
            label.appendChild(input);
            label.appendChild(el("span", "", mod.id));
            modBox.appendChild(label);
        });

        const fmtBox = document.getElementById("formats-container");
        clear(fmtBox);
        meta.formats.forEach(function (fmt) {
            const label = el("label", "checkbox-label");
            const input = document.createElement("input");
            input.type = "checkbox";
            input.name = "formats";
            input.value = fmt;
            input.checked = fmt === "html" || fmt === "json";
            input.addEventListener("change", updateCliPreview);
            label.appendChild(input);
            label.appendChild(el("span", "", fmt.toUpperCase()));
            fmtBox.appendChild(label);
        });
        updateCliPreview();
    }

    function renderSeverityChips() {
        const container = document.getElementById("severity-chips");
        clear(container);
        SEVERITIES.forEach(function (sev) {
            const chip = el("button", "chip" + (state.severityFilter === sev ? " active" : ""), sev);
            chip.type = "button";
            chip.addEventListener("click", function () {
                state.severityFilter = sev;
                renderSeverityChips();
                renderActiveView();
            });
            container.appendChild(chip);
        });
    }

    async function refreshRuns() {
        const resp = await apiFetch("/api/runs");
        const data = await resp.json();
        const list = document.getElementById("runs-list");
        const empty = document.getElementById("runs-empty");
        clear(list);
        if (!data.runs || data.runs.length === 0) {
            empty.classList.remove("hidden");
            return;
        }
        empty.classList.add("hidden");
        data.runs.forEach(function (run) {
            const li = document.createElement("li");
            const btn = el("button", "run-item");
            btn.type = "button";
            const firstTarget = (run.targets && run.targets.length > 0) ? run.targets[0] : run.scanId;
            const suffix = run.targets && run.targets.length > 1 ? " (+" + (run.targets.length - 1) + ")" : "";
            btn.appendChild(el("div", "run-url", firstTarget + suffix));
            const s = run.summary || {};
            btn.appendChild(el("div", "run-meta",
                (run.crawlEnabled ? "[crawl] " : "") +
                (s.totalFindings || 0) + " findings • max " + (s.maxSeverity || "NONE") + " • " + (s.durationMs || 0) + " ms"));
            btn.addEventListener("click", function () {
                loadRun(run.scanId);
            });
            li.appendChild(btn);
            list.appendChild(li);
        });
    }

    async function loadRun(scanId) {
        try {
            showError("");
            const resp = await apiFetch("/api/runs/" + encodeURIComponent(scanId));
            const data = await resp.json();
            renderReport(data.scanId, data.report, data.availableFormats || [], data.hostingContexts || []);
        } catch (err) {
            showError("Failed to load run: " + err.message);
        }
    }

    function renderReport(scanId, report, formats, hostingContexts) {
        state.currentScanId = scanId;
        state.currentReport = report;
        state.currentFormats = formats;

        document.getElementById("results-area").classList.remove("hidden");
        document.getElementById("report-meta").textContent =
            report.toolName + " v" + report.toolVersion + " • " + report.generatedAt +
            " • modules: " + (report.enabledModules || []).join(", ");
        document.getElementById("disclaimer-note").textContent =
            report.disclaimer + " (" + (report.cvssDisclaimer || "") + ")";

        const dlBox = document.getElementById("download-buttons");
        clear(dlBox);
        formats.forEach(function (fmt) {
            const btn = el("button", "btn btn-secondary", "Download " + fmt.toUpperCase());
            btn.type = "button";
            btn.addEventListener("click", function () {
                downloadReport(scanId, fmt);
            });
            dlBox.appendChild(btn);
        });

        const s = report.summary || {};
        const c = s.countsBySeverity || {};
        const cards = [
            ["Pages / Targets", (s.targetsSucceeded || 0) + "/" + (s.targetsRequested || 0)],
            ["Critical", c.CRITICAL || 0],
            ["High", c.HIGH || 0],
            ["Medium", c.MEDIUM || 0],
            ["Low", c.LOW || 0],
            ["Info", c.INFO || 0],
            ["Warnings", s.moduleWarnings || 0],
            ["Duration", (s.durationMs || 0) + " ms"]
        ];
        const cardBox = document.getElementById("summary-cards");
        clear(cardBox);
        cards.forEach(function (pair) {
            const card = el("div", "summary-card");
            card.appendChild(el("div", "lbl", pair[0]));
            card.appendChild(el("div", "val", pair[1]));
            cardBox.appendChild(card);
        });

        renderHostingContext(hostingContexts || []);
        renderBaselineSummary(report.baselineDiff);
        renderCrawlStats(report.crawlStats);
        renderDiagnostics(report.errors || [], report.warnings || []);
        renderActiveView();
    }

    function renderHostingContext(hostingContexts) {
        const panel = document.getElementById("hosting-context-panel");
        clear(panel);
        if (!hostingContexts || hostingContexts.length === 0) {
            panel.classList.add("hidden");
            return;
        }
        panel.classList.remove("hidden");
        panel.appendChild(el("strong", "", "Detected Hosting Context"));
        hostingContexts.forEach(function (hc) {
            const line = el("p", "small");
            line.appendChild(el("strong", "", hc.platform + " (" + hc.affectedTargets + "/" + hc.totalTargets + " targets): "));
            line.appendChild(el("span", "", hc.guidance));
            panel.appendChild(line);
        });
    }

    function renderBaselineSummary(baseline) {
        const panel = document.getElementById("baseline-panel");
        if (!panel) {
            return;
        }
        clear(panel);
        if (!baseline || !baseline.enabled) {
            panel.classList.add("hidden");
            return;
        }
        panel.classList.remove("hidden");
        panel.appendChild(el("strong", "", "Baseline Comparison"));
        let text = " (" + (baseline.baselinePath || "baseline.json") + "): new=" + (baseline.newCount || 0)
            + ", existing=" + (baseline.existingCount || 0)
            + ", resolved=" + (baseline.resolvedCount || 0);
        if (baseline.targetSetChanged) {
            text += " — Note: scanned target set differs from baseline.";
        }
        panel.appendChild(el("span", "", text));
    }

    function renderCrawlStats(crawl) {
        const panel = document.getElementById("crawl-stats-panel");
        const grid = document.getElementById("crawl-stats-grid");
        const skippedBox = document.getElementById("skipped-scope-container");
        const authGateBox = document.getElementById("auth-gate-container");
        const clustersBox = document.getElementById("spa-clusters-container");
        clear(grid);
        clear(skippedBox);
        if (authGateBox) {
            clear(authGateBox);
        }
        clear(clustersBox);
        if (!crawl || !crawl.enabled) {
            panel.classList.add("hidden");
            return;
        }
        panel.classList.remove("hidden");
        const items = [
            ["Seeds", crawl.seedCount],
            ["Discovered", crawl.pagesDiscovered],
            ["Scanned", crawl.pagesScanned],
            ["Failed", crawl.pagesFailed],
            ["Sitemap URLs", crawl.sitemapUrlsFound],
            ["Max Depth", crawl.maxDepthReached],
            ["Skip Robots", crawl.skippedByRobots],
            ["Skip Safety", crawl.skippedBySafetyFilter],
            ["Skip Assets", crawl.skippedByAssetFilter],
            ["Skip Query Cap", crawl.skippedByQueryCap],
            ["Skip Scope", crawl.skippedByScope],
            ["Skip Cap", crawl.skippedByCap],
            ["Timed Out", crawl.timedOut ? "Yes" : "No"]
        ];
        items.forEach(function (pair) {
            const cell = el("div", "crawl-cell");
            cell.appendChild(el("div", "lbl", pair[0]));
            cell.appendChild(el("div", "val", pair[1] || 0));
            grid.appendChild(cell);
        });

        if (crawl.skippedScopeSample && crawl.skippedScopeSample.length > 0) {
            const sampleLen = crawl.skippedScopeSample.length;
            const totalSkipped = crawl.skippedByScope || 0;
            const capped = sampleLen >= 15 && totalSkipped > sampleLen;
            const details = document.createElement("details");
            details.appendChild(el("summary", "",
                "Skipped out-of-scope sample (" + sampleLen + " unique origin+path"
                + (capped ? " sampled; cap reached, " : "; ")
                + totalSkipped + " skipped link occurrences)"));
            const ul = el("ul", "url-list mono");
            crawl.skippedScopeSample.forEach(function (u) {
                ul.appendChild(el("li", "", u));
            });
            details.appendChild(ul);
            skippedBox.appendChild(details);
        }

        if (authGateBox && crawl.authGateDetected) {
            const gateUrl = (crawl.authGateUrl && String(crawl.authGateUrl).trim())
                ? String(crawl.authGateUrl).trim()
                : "login route";
            const gateBox = el("div", "spa-banner");
            gateBox.appendChild(el("strong", "",
                "Note: Crawl landed on login page (" + gateUrl + "); authenticated pages were not discovered or audited."));
            authGateBox.appendChild(gateBox);
        }

        if (authGateBox && crawl.jsShellDetected) {
            const shellBox = el("div", "spa-banner");
            shellBox.appendChild(el("strong", "",
                "Note: Single HTML page contains JS app shell markers; client-side routes require JS execution which WirePrism does not perform."));
            authGateBox.appendChild(shellBox);
        }

        (crawl.identicalBodyClusters || []).forEach(function (cluster) {
            const box = el("div", "spa-banner");
            box.appendChild(el("strong", "", cluster.count +
                " routes returned identical HTML body — possible SPA fallback; client-side routes require JS execution which WirePrism does not perform. "));
            box.appendChild(el("code", "mono", "hash:" + cluster.bodyHashPrefix));
            const details = document.createElement("details");
            details.appendChild(el("summary", "", "Clustered URLs (" + cluster.count + ")"));
            const ul = el("ul", "url-list mono");
            (cluster.urls || []).forEach(function (u) {
                ul.appendChild(el("li", "", u));
            });
            details.appendChild(ul);
            box.appendChild(details);
            clustersBox.appendChild(box);
        });
    }

    function matchesFilter(severity, haystack) {
        if (state.severityFilter !== "ALL" && severity !== state.severityFilter) {
            return false;
        }
        if (state.searchQuery) {
            return haystack.toLowerCase().indexOf(state.searchQuery) >= 0;
        }
        return true;
    }

    function renderActiveView() {
        const groupedBtn = document.getElementById("view-grouped-btn");
        const targetBtn = document.getElementById("view-target-btn");
        const findingsBox = document.getElementById("findings-container");
        const targetsBox = document.getElementById("targets-container");

        if (state.viewMode === "grouped") {
            groupedBtn.classList.add("active");
            targetBtn.classList.remove("active");
            findingsBox.classList.remove("hidden");
            targetsBox.classList.add("hidden");
            renderGroupedFindings(findingsBox);
        } else {
            targetBtn.classList.add("active");
            groupedBtn.classList.remove("active");
            findingsBox.classList.add("hidden");
            targetsBox.classList.remove("hidden");
            renderByTarget(targetsBox);
        }
    }

    function renderGroupedFindings(container) {
        clear(container);
        const groups = (state.currentReport && state.currentReport.groupedFindings) || [];
        const visible = groups.filter(function (g) {
            const hay = [
                g.ruleId, g.moduleId, g.title, g.description, g.remediation,
                (g.affectedUrls || []).join(" "),
                (g.sampleEvidence || []).join(" ")
            ].join(" ");
            return matchesFilter(g.severity, hay);
        });

        if (visible.length === 0) {
            container.appendChild(el("p", "muted small", "No findings match the current filter."));
            return;
        }

        visible.forEach(function (g) {
            const card = el("div", "finding-card");
            const head = el("div", "finding-head");
            head.appendChild(el("span", "badge badge-" + g.severity, g.severity));
            if (g.baselineStatus) {
                head.appendChild(el("span", "badge baseline-" + g.baselineStatus, g.baselineStatus));
            }
            head.appendChild(el("code", "mono", g.ruleId));
            head.appendChild(el("span", "finding-title", g.title));
            head.appendChild(el("span", "pill muted-pill", "Affected URLs (" + g.affectedCount + ")"));
            card.appendChild(head);

            const cvss = g.cvss || {};
            card.appendChild(el("div", "finding-meta",
                "Module: " + g.moduleId +
                " | Confidence: " + g.confidence +
                " | CWE: " + ((g.cwes && g.cwes.length > 0) ? g.cwes.join(", ") : "N/A") +
                " | CVSS v3.1: " + (cvss.baseScore !== undefined ? cvss.baseScore.toFixed(1) : "0.0") +
                " (" + (cvss.rating || "None") + ") — " + (cvss.vector || "")));

            card.appendChild(el("p", "small", g.description));

            if (g.sampleEvidence && g.sampleEvidence.length > 0) {
                card.appendChild(el("div", "small", "Evidence (sanitized, distinct sample):"));
                g.sampleEvidence.forEach(function (ev) {
                    card.appendChild(el("div", "evidence-box", ev));
                });
            }

            const rem = el("p", "small");
            rem.appendChild(el("strong", "", "Remediation: "));
            rem.appendChild(el("span", "", g.remediation));
            card.appendChild(rem);

            const details = document.createElement("details");
            details.appendChild(el("summary", "", "Affected URLs (" + g.affectedCount + ")"));
            const ul = el("ul", "url-list mono");
            (g.affectedUrls || []).forEach(function (u) {
                ul.appendChild(el("li", "", u));
            });
            details.appendChild(ul);
            card.appendChild(details);

            if (g.references && g.references.length > 0) {
                card.appendChild(el("div", "finding-meta", "References: " + g.references.join(", ")));
            }
            container.appendChild(card);
        });
    }

    function renderByTarget(container) {
        clear(container);
        const targets = (state.currentReport && state.currentReport.targets) || [];
        const flatFindings = (state.currentReport && state.currentReport.findings) || [];

        if (targets.length === 0) {
            container.appendChild(el("p", "muted small", "No targets completed successfully."));
            return;
        }

        const findingsByUrl = {};
        flatFindings.forEach(function (f) {
            if (!findingsByUrl[f.targetUrl]) {
                findingsByUrl[f.targetUrl] = [];
            }
            findingsByUrl[f.targetUrl].push(f);
        });

        targets.forEach(function (t) {
            const targetFindings = (findingsByUrl[t.finalUrl] || []).filter(function (f) {
                const hay = [f.ruleId, f.title, f.evidence, t.finalUrl, t.detectedPlatform || ""].join(" ");
                return matchesFilter(f.severity, hay);
            });
            if (state.severityFilter !== "ALL" && targetFindings.length === 0) {
                return;
            }
            if (state.searchQuery) {
                const metaHay = [t.finalUrl, t.contentType || "", t.detectedPlatform || "", (t.passedChecks || []).join(" ")].join(" ").toLowerCase();
                if (targetFindings.length === 0 && metaHay.indexOf(state.searchQuery) < 0) {
                    return;
                }
            }

            const card = el("div", "target-card");
            const head = el("div", "target-head");
            head.appendChild(el("span", "pill muted-pill", String(t.statusCode)));
            head.appendChild(el("span", "mono", t.finalUrl));
            if (t.detectedPlatform) {
                head.appendChild(el("span", "pill platform-pill", t.detectedPlatform));
            }
            card.appendChild(head);

            card.appendChild(el("div", "finding-meta",
                "Content-Type: " + (t.contentType || "-") +
                " | Body Hash: " + (t.bodyHashPrefix || "-") +
                " | Duration: " + (t.durationMs || 0) + " ms" +
                " | Findings: " + (t.findingCount || 0) +
                (t.bodySkippedReason ? " | Body Skipped: " + t.bodySkippedReason : "") +
                (t.bodyTruncated ? " | Truncated: Yes" : "")));

            if (t.redirectChain && t.redirectChain.length > 0) {
                card.appendChild(el("div", "finding-meta mono", "Redirects: " + t.redirectChain.join(" | ")));
            }

            if (t.passedChecks && t.passedChecks.length > 0) {
                const row = el("div", "passed-row");
                t.passedChecks.forEach(function (chk) {
                    row.appendChild(el("span", "pill ok-pill", chk));
                });
                card.appendChild(row);
            }

            if (targetFindings.length > 0) {
                const details = document.createElement("details");
                details.appendChild(el("summary", "", "Findings on this target (" + targetFindings.length + ")"));
                targetFindings.forEach(function (f) {
                    const row = el("div", "finding-meta");
                    row.appendChild(el("span", "badge badge-" + f.severity, f.severity));
                    row.appendChild(el("span", "", " "));
                    row.appendChild(el("code", "mono", f.ruleId));
                    row.appendChild(el("span", "", " " + f.title + " — " + f.evidence));
                    details.appendChild(row);
                });
                card.appendChild(details);
            }

            container.appendChild(card);
        });
    }

    function renderDiagnostics(errors, warnings) {
        const panel = document.getElementById("diagnostics-panel");
        const errBox = document.getElementById("errors-container");
        const warnBox = document.getElementById("warnings-container");
        clear(errBox);
        clear(warnBox);

        if (errors.length === 0 && warnings.length === 0) {
            panel.classList.add("hidden");
            return;
        }
        panel.classList.remove("hidden");

        if (errors.length > 0) {
            errBox.appendChild(el("h3", "", "Target Errors (" + errors.length + ")"));
            const ul = el("ul", "diag-list errors");
            errors.forEach(function (e) {
                ul.appendChild(el("li", "", e.targetUrl + " — " + e.reason));
            });
            errBox.appendChild(ul);
        }
        if (warnings.length > 0) {
            warnBox.appendChild(el("h3", "", "Module Warnings (" + warnings.length + ")"));
            const ul = el("ul", "diag-list");
            warnings.forEach(function (w) {
                ul.appendChild(el("li", "", "[" + w.moduleId + "] " + w.targetUrl + " — " + w.message));
            });
            warnBox.appendChild(ul);
        }
    }

    function syncCrawlUi() {
        const crawlBox = document.getElementById("crawl-enabled");
        const methodSelect = document.getElementById("method-select");
        const headOpt = methodSelect.querySelector("option[value='HEAD']");
        if (crawlBox.checked) {
            if (methodSelect.value === "HEAD") {
                methodSelect.value = "GET";
            }
            if (headOpt) {
                headOpt.disabled = true;
            }
        } else {
            if (headOpt) {
                headOpt.disabled = false;
            }
        }
        updateCliPreview();
    }

    function applyImportedConfig(cfg) {
        if (cfg.targets && cfg.targets.length > 0) {
            document.getElementById("targets-input").value = cfg.targets.join("\n");
        }
        if (cfg.allowHosts) {
            document.getElementById("allow-hosts-input").value = cfg.allowHosts.join(", ");
        }
        document.getElementById("allow-private").checked = Boolean(cfg.allowPrivateIps);
        document.getElementById("local-warning-badge").classList.toggle("hidden", !cfg.allowPrivateIps);
        document.getElementById("include-www").checked = Boolean(cfg.includeWww);
        document.getElementById("method-select").value = cfg.method || "GET";
        document.getElementById("fail-on-select").value = cfg.failOn || "high";

        document.getElementById("rate-limit-ms").value =
            (cfg.rateLimitMs !== undefined && cfg.rateLimitMs !== null) ? String(cfg.rateLimitMs) : "";
        if (cfg.timeoutSec !== undefined && cfg.timeoutSec !== null) {
            document.getElementById("timeout-sec").value = String(cfg.timeoutSec);
        }
        if (cfg.maxRedirects !== undefined && cfg.maxRedirects !== null) {
            document.getElementById("max-redirects").value = String(cfg.maxRedirects);
        }
        if (cfg.threads !== undefined && cfg.threads !== null) {
            document.getElementById("threads-input").value = String(cfg.threads);
        }

        if (cfg.crawl) {
            document.getElementById("crawl-enabled").checked = Boolean(cfg.crawl.enabled);
            document.getElementById("crawl-max-pages").value = cfg.crawl.maxPages !== undefined ? String(cfg.crawl.maxPages) : "25";
            document.getElementById("crawl-max-depth").value = cfg.crawl.maxDepth !== undefined ? String(cfg.crawl.maxDepth) : "2";
            document.getElementById("crawl-timeout-sec").value = cfg.crawl.timeoutSec !== undefined ? String(cfg.crawl.timeoutSec) : "60";
            document.getElementById("crawl-respect-robots").checked = cfg.crawl.respectRobots !== false;
        }
        syncCrawlUi();

        const selectedModules = (cfg.modules === "all" || !cfg.modules)
            ? null
            : new Set(cfg.modules.split(",").map(function (s) { return s.trim().toLowerCase(); }));
        document.querySelectorAll("input[name='modules']").forEach(function (cb) {
            cb.checked = selectedModules === null || selectedModules.has(cb.value);
        });

        const selectedFormats = new Set((cfg.formats || "html,json").split(",").map(function (s) {
            return s.trim().toLowerCase();
        }));
        document.querySelectorAll("input[name='formats']").forEach(function (cb) {
            cb.checked = selectedFormats.has(cb.value);
        });
        updateCliPreview();
    }

    async function handleImportYaml() {
        const text = document.getElementById("yaml-input").value.trim();
        if (!text) {
            showError("Paste or choose a wireprism.yaml file first.");
            return;
        }
        try {
            showError("");
            const resp = await apiFetch("/api/parse-config", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ yaml: text })
            });
            const data = await resp.json();
            applyImportedConfig(data.config || {});
            const ignoredBox = document.getElementById("yaml-ignored-notice");
            if (ignoredBox) {
                const ignored = data.ignoredFields || [];
                if (ignored.length > 0) {
                    ignoredBox.textContent = "Note: YAML field(s) not editable in Web UI and ignored for UI scans (use CLI): " + ignored.join(", ");
                    ignoredBox.classList.remove("hidden");
                } else {
                    ignoredBox.textContent = "";
                    ignoredBox.classList.add("hidden");
                }
            }
            document.getElementById("scan-status").textContent = "Imported wireprism.yaml settings.";
        } catch (err) {
            showError("YAML import failed: " + err.message);
        }
    }

    async function handleSubmitScan(ev) {
        ev.preventDefault();
        showError("");

        const targets = document.getElementById("targets-input").value
            .split(/\r?\n/)
            .map(function (s) { return s.trim(); })
            .filter(Boolean);
        const allowHosts = document.getElementById("allow-hosts-input").value
            .split(",")
            .map(function (s) { return s.trim(); })
            .filter(Boolean);
        const modules = Array.from(document.querySelectorAll("input[name='modules']:checked"))
            .map(function (cb) { return cb.value; });
        const formats = Array.from(document.querySelectorAll("input[name='formats']:checked"))
            .map(function (cb) { return cb.value; });

        if (targets.length === 0) {
            showError("Enter at least one target URL.");
            return;
        }
        if (modules.length === 0) {
            showError("Select at least one passive module.");
            return;
        }
        if (formats.length === 0) {
            showError("Select at least one report format.");
            return;
        }

        let maxPages;
        let maxDepth;
        let crawlTimeoutSec;
        let rateLimitMs;
        let timeoutSec;
        let maxRedirects;
        let threads;
        try {
            maxPages = parseStrictInt(document.getElementById("crawl-max-pages").value, "Max Pages", 1, 200);
            maxDepth = parseStrictInt(document.getElementById("crawl-max-depth").value, "Max Depth", 0, 5);
            crawlTimeoutSec = parseStrictInt(document.getElementById("crawl-timeout-sec").value, "Crawl Timeout (s)", 5, 300);
            rateLimitMs = parseOptionalStrictInt(document.getElementById("rate-limit-ms").value, "Rate Limit (ms)", 0, 60000);
            timeoutSec = parseStrictInt(document.getElementById("timeout-sec").value, "Request Timeout (s)", 1, 120);
            maxRedirects = parseStrictInt(document.getElementById("max-redirects").value, "Max Redirects", 0, 5);
            threads = parseStrictInt(document.getElementById("threads-input").value, "Threads", 1, 64);
        } catch (valErr) {
            showError(valErr.message);
            return;
        }

        const payload = {
            targets: targets,
            allowHosts: allowHosts,
            allowPrivateIps: document.getElementById("allow-private").checked,
            includeWww: document.getElementById("include-www").checked,
            method: document.getElementById("method-select").value,
            modules: modules,
            formats: formats,
            failOn: document.getElementById("fail-on-select").value,
            threads: threads,
            timeoutSec: timeoutSec,
            maxRedirects: maxRedirects,
            crawl: {
                enabled: document.getElementById("crawl-enabled").checked,
                maxPages: maxPages,
                maxDepth: maxDepth,
                timeoutSec: crawlTimeoutSec,
                respectRobots: document.getElementById("crawl-respect-robots").checked
            }
        };
        if (rateLimitMs !== null) {
            payload.rateLimitMs = rateLimitMs;
        }

        const btn = document.getElementById("start-scan-btn");
        const status = document.getElementById("scan-status");
        btn.disabled = true;
        status.textContent = "Running passive scan...";
        try {
            const resp = await apiFetch("/api/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });
            const data = await resp.json();
            renderReport(data.scanId, data.report, data.availableFormats || [], data.hostingContexts || []);
            await refreshRuns();
            status.textContent = "Scan completed.";
        } catch (err) {
            showError(err.message);
            status.textContent = "";
        } finally {
            btn.disabled = false;
        }
    }

    function bindEvents() {
        document.getElementById("theme-toggle").addEventListener("click", function () {
            const light = document.body.classList.toggle("light");
            this.textContent = light ? "Dark Theme" : "Light Theme";
        });
        document.getElementById("crawl-enabled").addEventListener("change", syncCrawlUi);
        document.getElementById("allow-private").addEventListener("change", function () {
            document.getElementById("local-warning-badge").classList.toggle("hidden", !this.checked);
            updateCliPreview();
        });
        [
            "targets-input", "allow-hosts-input", "method-select", "fail-on-select",
            "include-www", "crawl-max-pages", "crawl-max-depth", "crawl-timeout-sec",
            "crawl-respect-robots", "rate-limit-ms", "timeout-sec", "max-redirects", "threads-input"
        ].forEach(function (id) {
            const node = document.getElementById(id);
            if (node) {
                node.addEventListener("input", updateCliPreview);
                node.addEventListener("change", updateCliPreview);
            }
        });
        document.getElementById("copy-cli-btn").addEventListener("click", async function () {
            const text = document.getElementById("cli-preview").textContent || "";
            const status = document.getElementById("copy-cli-status");
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
                try {
                    await navigator.clipboard.writeText(text);
                    status.textContent = "Copied!";
                    window.setTimeout(function () { status.textContent = ""; }, 2000);
                    return;
                } catch (_err) {
                    // Fall through to safe manual message.
                }
            }
            status.textContent = "Clipboard unavailable — copy manually.";
            window.setTimeout(function () { status.textContent = ""; }, 3000);
        });
        document.getElementById("scan-form").addEventListener("submit", handleSubmitScan);
        document.getElementById("import-yaml-btn").addEventListener("click", handleImportYaml);
        document.getElementById("yaml-file-input").addEventListener("change", function () {
            const file = this.files && this.files[0];
            if (!file) {
                return;
            }
            if (file.size > 65536) {
                showError("YAML file exceeds 64 KiB limit.");
                return;
            }
            const reader = new FileReader();
            reader.addEventListener("load", function () {
                document.getElementById("yaml-input").value = String(reader.result || "");
            });
            reader.readAsText(file);
        });
        document.getElementById("view-grouped-btn").addEventListener("click", function () {
            state.viewMode = "grouped";
            renderActiveView();
        });
        document.getElementById("view-target-btn").addEventListener("click", function () {
            state.viewMode = "target";
            renderActiveView();
        });
        document.getElementById("search-input").addEventListener("input", function () {
            state.searchQuery = this.value.trim().toLowerCase();
            renderActiveView();
        });
    }

    async function init() {
        extractTokenFromHash();
        bindEvents();
        renderSeverityChips();
        syncCrawlUi();

        if (!state.token) {
            document.getElementById("token-warning").classList.remove("hidden");
            document.getElementById("start-scan-btn").disabled = true;
            return;
        }
        try {
            const resp = await apiFetch("/api/meta");
            const meta = await resp.json();
            renderMeta(meta);
            await refreshRuns();
        } catch (err) {
            document.getElementById("start-scan-btn").disabled = true;
            showError("Initialization failed: " + err.message);
        }
    }

    document.addEventListener("DOMContentLoaded", init);
})();

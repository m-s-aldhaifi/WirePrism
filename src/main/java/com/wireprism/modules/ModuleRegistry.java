package com.wireprism.modules;

import com.wireprism.config.Sanitizer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Registry of all built-in strictly passive WirePrism audit modules.
 */
public final class ModuleRegistry {
    private final Map<String, VulnerabilityModule> modulesById;

    public ModuleRegistry() {
        this(List.of(
                new SecurityHeadersAuditor(),
                new CookieSecurityAuditor(),
                new CorsPolicyAuditor(),
                new ServerInfoDisclosureAuditor(),
                new SqlInjectionScanner(),
                new XssScanner(),
                new TlsPostureAuditor(),
                new HtmlHygieneAuditor()
        ));
    }

    public ModuleRegistry(List<VulnerabilityModule> modules) {
        Objects.requireNonNull(modules, "modules must not be null");
        Map<String, VulnerabilityModule> map = new LinkedHashMap<>();
        for (VulnerabilityModule module : modules) {
            Objects.requireNonNull(module, "module must not be null");
            String id = Objects.requireNonNull(module.id(), "module id must not be null")
                    .trim().toLowerCase(Locale.ROOT);
            if (id.isEmpty()) {
                throw new IllegalArgumentException("Module ID must not be blank.");
            }
            if (map.putIfAbsent(id, module) != null) {
                throw new IllegalArgumentException("Duplicate module ID: " + Sanitizer.sanitizeForLog(id));
            }
        }
        this.modulesById = Collections.unmodifiableMap(map);
    }

    public List<VulnerabilityModule> allModules() {
        return List.copyOf(modulesById.values());
    }

    public List<VulnerabilityModule> select(String spec) {
        if (spec == null || spec.isBlank() || "all".equalsIgnoreCase(spec.trim())) {
            return allModules();
        }
        List<VulnerabilityModule> selected = new ArrayList<>();
        for (String raw : spec.split(",", -1)) {
            String id = raw.trim().toLowerCase(Locale.ROOT);
            if (id.isEmpty()) {
                throw new IllegalArgumentException("Empty module ID in --modules list.");
            }
            VulnerabilityModule module = modulesById.get(id);
            if (module == null) {
                throw new IllegalArgumentException(
                        "Unknown module ID '" + Sanitizer.sanitizeForLog(id)
                                + "'. Run --list-modules to view available IDs.");
            }
            if (!selected.contains(module)) {
                selected.add(module);
            }
        }
        if (selected.isEmpty()) {
            throw new IllegalArgumentException("At least one module must be selected.");
        }
        return List.copyOf(selected);
    }
}

# Third-Party Notices

WirePrism itself is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).
The shaded executable JAR (`target/wireprism.jar`) bundles the following runtime libraries,
verified directly from `pom.xml`, `target/wireprism.jar` (`META-INF/maven/`), and Maven artifact metadata.

## Summary of Bundled Runtime Dependencies

| Group ID | Artifact ID | Version | License |
| :--- | :--- | :--- | :--- |
| `info.picocli` | `picocli` | `4.7.7` | Apache License 2.0 |
| `org.thymeleaf` | `thymeleaf` | `3.1.7.RELEASE` | Apache License 2.0 |
| `ognl` | `ognl` | `3.4.17` | Apache License 2.0 |
| `org.javassist` | `javassist` | `3.33.0-GA` | Tri-licensed: MPL 1.1 / LGPL 2.1 / Apache License 2.0 |
| `org.attoparser` | `attoparser` | `2.0.10.RELEASE` | Apache License 2.0 |
| `org.unbescape` | `unbescape` | `1.1.8.RELEASE` | Apache License 2.0 |
| `io.github.openhtmltopdf` | `openhtmltopdf-core` | `1.2.9` | **LGPL-2.1-or-later** |
| `io.github.openhtmltopdf` | `openhtmltopdf-pdfbox` | `1.2.9` | **LGPL-2.1-or-later** |
| `org.apache.pdfbox` | `pdfbox` | `3.0.8` | Apache License 2.0 |
| `org.apache.pdfbox` | `fontbox` | `3.0.8` | Apache License 2.0 |
| `org.apache.pdfbox` | `xmpbox` | `3.0.8` | Apache License 2.0 |
| `org.apache.pdfbox` | `pdfbox-io` | `3.0.8` | Apache License 2.0 |
| `de.rototor.pdfbox` | `graphics2d` | `3.0.1` | Apache License 2.0 |
| `commons-logging` | `commons-logging` | `1.4.0` | Apache License 2.0 |
| `com.fasterxml.jackson.core` | `jackson-databind` | `2.23.1` | Apache License 2.0 |
| `com.fasterxml.jackson.core` | `jackson-core` | `2.23.1` | Apache License 2.0 |
| `com.fasterxml.jackson.core` | `jackson-annotations` | `2.23` | Apache License 2.0 |
| `com.fasterxml.jackson.datatype` | `jackson-datatype-jsr310` | `2.23.1` | Apache License 2.0 |
| `com.fasterxml.jackson.dataformat` | `jackson-dataformat-yaml` | `2.23.1` | Apache License 2.0 |
| `org.yaml` | `snakeyaml` | `2.5` | Apache License 2.0 |
| `org.slf4j` | `slf4j-api` | `2.0.20` | MIT License |
| `ch.qos.logback` | `logback-classic` | `1.6.10` | Dual-licensed: EPL-2.0 / LGPL-2.1-only |
| `ch.qos.logback` | `logback-core` | `1.6.10` | Dual-licensed: EPL-2.0 / LGPL-2.1-only |

### Embedded Third-Party Notices Inside Shaded Artifacts

The shaded JAR also retains upstream notice/license files in `META-INF/`:

- `META-INF/LICENSE-LGPL-2.1.txt` and `META-INF/LICENSE-LGPL-3.txt` (from `openhtmltopdf`)
- `META-INF/LICENSE-W3C-TEST` (from `openhtmltopdf`)
- `META-INF/FastDoubleParser-LICENSE` (MIT License, Werner Randelshofer; bundled inside Jackson Core) and `META-INF/FastDoubleParser-ThirdParty-LICENSE`
- `META-INF/Schubfach-LICENSE` (Raffaello Giulietti; bundled inside Jackson Core)
- Appended `META-INF/LICENSE`, `META-INF/LICENSE.txt`, `META-INF/NOTICE`, and `META-INF/NOTICE.txt`

### Test-Only Dependencies (NOT Bundled in `wireprism.jar`)

| Group ID | Artifact ID | Version | Scope |
| :--- | :--- | :--- | :--- |
| `org.junit.jupiter` | `junit-jupiter` | `5.14.5` | `test` |
| `com.squareup.okhttp3` | `mockwebserver` | `4.12.1` | `test` |

---

## LGPL-2.1-or-Later Notice for `openhtmltopdf`

WirePrism uses **`io.github.openhtmltopdf:openhtmltopdf-core:1.2.9`** and
**`io.github.openhtmltopdf:openhtmltopdf-pdfbox:1.2.9`** for offline PDF report rendering.
Both artifacts declare **GNU Lesser General Public License (LGPL), version 2.1 or later**
in their Maven POMs (`https://github.com/openhtmltopdf/openhtmltopdf`).

### Inspecting, Replacing, or Relinking

Because `target/wireprism.jar` is packaged as a shaded executable JAR via `maven-shade-plugin`,
downstream redistributors and end users who wish to modify, replace, or relink `openhtmltopdf`
(or any other bundled library) can do so directly from WirePrism's source tree:

1. Obtain the complete WirePrism source code, including [`pom.xml`](pom.xml) (where `<openhtmltopdf.version>` is declared).
2. Update or substitute the `io.github.openhtmltopdf:openhtmltopdf-pdfbox` dependency version (or override it via your local Maven repository `~/.m2/repository`).
3. Rebuild the JAR with:
   ```bash
   mvn -B clean verify
   ```
4. The resulting `target/wireprism.jar` links your replacement artifact and retains upstream license/notice texts under `META-INF/`.

> **Note:** WirePrism does **not** redistribute modified forks of `openhtmltopdf`.
> This project is also dual-notice mindful for `logback-classic` / `logback-core` (used under **EPL-2.0** or **LGPL-2.1-only**)
> and `javassist` (used under **Apache License 2.0**, MPL 1.1, or LGPL 2.1).
> Review your organization's compliance obligations before redistributing shaded binaries externally.

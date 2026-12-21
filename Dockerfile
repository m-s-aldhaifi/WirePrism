# Multi-stage Dockerfile compatible with both Podman (`podman build`) and Docker (`docker build`).
# Base images are pinned to verified multi-arch OCI manifest-list digests (linux/amd64, linux/arm64).
FROM docker.io/library/maven:3.10.2-eclipse-temurin-27@sha256:f290c21ed5f807f94c4d9cb4bfd7d73fa2be3b3905ee508130352935eea0e23f AS build

WORKDIR /workspace
COPY pom.xml ./
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B clean verify

FROM docker.io/library/eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70 AS runtime

RUN addgroup -S -g 10001 wireprism \
    && adduser -S -u 10001 -G wireprism -h /app -s /sbin/nologin wireprism \
    && mkdir -p /app/reports \
    && chown -R wireprism:wireprism /app

WORKDIR /app
COPY --from=build --chown=wireprism:wireprism /workspace/target/wireprism.jar /app/wireprism.jar

USER 10001:10001
ENTRYPOINT ["java", "-jar", "/app/wireprism.jar"]

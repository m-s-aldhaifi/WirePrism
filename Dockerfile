# Multi-stage Dockerfile compatible with both Podman (`podman build`) and Docker (`docker build`).
# Base images are pinned to verified multi-arch OCI manifest-list digests (linux/amd64, linux/arm64).
FROM --platform=$BUILDPLATFORM docker.io/library/maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build

WORKDIR /workspace
COPY pom.xml ./
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B clean verify

FROM docker.io/library/eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70 AS runtime

RUN apk upgrade --no-cache \
    && addgroup -S -g 10001 wireprism \
    && adduser -S -u 10001 -G wireprism -h /app -s /sbin/nologin wireprism \
    && mkdir -p /app/reports \
    && chown -R wireprism:wireprism /app

WORKDIR /app
COPY --from=build --chown=wireprism:wireprism /workspace/target/wireprism.jar /app/wireprism.jar

LABEL org.opencontainers.image.description="Offline-capable, strictly passive DevSecOps HTTP/HTTPS security & policy auditor built on Java 21."

USER 10001:10001
ENTRYPOINT ["java", "-jar", "/app/wireprism.jar"]

# Multi-stage build for Spring Boot application
# Stage 1: Build the application
# Runs on the build machine's architecture: the JAR is portable, so there is nothing to gain from
# compiling it under emulation during a cross-architecture build.
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-21-alpine AS build

# Build-time memory cap. Compose's deploy.resources limits apply to running containers, not to
# builds, and Maven's JVM otherwise takes a quarter of the host's RAM; building this alongside the
# frontend and a running stack has frozen a 15 GB machine. Override with BUILD_JVM_MAX_HEAP.
ARG BUILD_JVM_MAX_HEAP=768m
ENV MAVEN_OPTS="-Xmx${BUILD_JVM_MAX_HEAP} -XX:+UseSerialGC -XX:TieredStopAtLevel=1"

WORKDIR /app

# Copy pom.xml and download dependencies (cached layer). .mvn/maven.config makes the resolver retry,
# with backoff, when Maven Central rate-limits (429) or fails a download (#956).
COPY .mvn .mvn
COPY pom.xml .
RUN mvn dependency:go-offline -B

# Copy source code and build
COPY src ./src
RUN mvn clean package -DskipTests -B

# Stage 2: nDPI for architectures ntop publishes no package for
# ntop's apt repo is x64-only, so arm64 compiles the same stable branch from source and installs
# it into /out. On amd64 this stage is a no-op and /out is empty.
# Any other architecture stops here with a clear error: see docs/getting-started/supported-architectures.rst.
#
# NDPI_BRANCH is a branch rather than a commit so a no-cache rebuild picks up upstream's security
# fixes, matching the rolling ntop package on amd64. Move it when ntop's package moves to a new major.
FROM eclipse-temurin:21-jre-jammy AS ndpi
# Parallel compile jobs for nDPI. Every core (nproc) competes with everything else on the machine;
# a couple is enough. Override with BUILD_JOBS.
ARG BUILD_JOBS=2
ARG TARGETARCH
ARG NDPI_BRANCH=6.0-stable
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    mkdir -p /out/opt && \
    case "$TARGETARCH" in \
        amd64) exit 0 ;; \
        arm64) ;; \
        *) echo "Unsupported architecture '$TARGETARCH': TracePcap supports amd64 and arm64." >&2; exit 1 ;; \
    esac && \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        autoconf \
        automake \
        build-essential \
        ca-certificates \
        git \
        libpcap-dev \
        libtool \
        pkg-config && \
    git clone --depth 1 --branch "$NDPI_BRANCH" https://github.com/ntop/nDPI.git /tmp/nDPI && \
    cd /tmp/nDPI && \
    ./autogen.sh && \
    ./configure --prefix=/usr && \
    make -j"${BUILD_JOBS}" && \
    make install DESTDIR=/out && \
    rm -rf /out/usr/include /out/usr/lib/pkgconfig /out/usr/lib/libndpi.a && \
    find /out/usr -type f \( -name ndpiReader -o -name 'libndpi.so*' \) -exec strip {} + && \
    printf '%s-%s' "$NDPI_BRANCH" "$(git rev-parse --short HEAD)" > /out/opt/ndpi-version

# Stage 3: Runtime
FROM eclipse-temurin:21-jre-jammy
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/NotYuSheng/TracePcap"

ARG TARGETARCH
# Signing key of Launchpad's ~oisf/suricata-8.0 PPA (api.launchpad.net …/suricata-8.0 → signing_key_fingerprint).
ARG SURICATA_PPA_KEY=121504ADE276E141AD704A75AC10378CF205C960

WORKDIR /app

# Install runtime dependencies:
#   tshark    — PCAP/pcapng parser
#   ndpi      — ndpiReader for application-layer DPI (latest from ntop apt repo on amd64,
#               compiled in the `ndpi` stage on arm64)
#   suricata  — offline IDS engine for signature-based threat detection (eve.json), 8.0.x from
#               OISF's suricata-8.0 PPA (#1269): jammy's own package is 6.0.4, an end-of-life line
#   tzdata    — timezone data
#   gosu      — privilege-drop helper for entrypoint
#   yara      — yara/yarac for the optional YARA file scan (#1488); idle unless YARA_RULES_PATH is
#               set. No rules are bundled: operators supply their own, so nothing is fetched
#
# The ntop apt repo is required because Ubuntu 22.04's built-in nDPI (4.2-2)
# lacks H.225/H.245 session tracking and several protocol signatures added in v5.
#
# nDPI is intentionally unpinned: ntop's stable repo only keeps the latest
# rolling build, so pinning an exact version breaks the build once that .deb is
# rotated out (404). We always install the latest available and record it in
# /opt/ndpi-version. To refresh nDPI: rebuild the image and redeploy
# (offline: run pull-and-save-images.sh, transfer tracepcap-backend.tar, load-images.sh).
#
# BuildKit cache mounts keep downloaded apt packages cached across rebuilds.
COPY --from=ndpi /out/ /
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg && \
    if [ "$TARGETARCH" = "amd64" ]; then \
        curl -fsSL https://packages.ntop.org/apt-stable/ntop.key \
            | gpg --dearmor -o /usr/share/keyrings/ntop-keyring.gpg && \
        echo "deb [signed-by=/usr/share/keyrings/ntop-keyring.gpg] https://packages.ntop.org/apt-stable/22.04/ x64/" \
            > /etc/apt/sources.list.d/ntop.list && \
        NDPI_PACKAGES="ndpi"; \
    else \
        NDPI_PACKAGES="libpcap0.8"; \
    fi && \
    # OISF's suricata-8.0 PPA: stays on the 8.x line (suricata-stable would jump majors), built for
    # amd64 and arm64. The key is fetched by its pinned fingerprint and the build fails if the
    # keyserver hands back anything else.
    curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x${SURICATA_PPA_KEY}" \
        | gpg --dearmor -o /usr/share/keyrings/oisf-suricata.gpg && \
    gpg --show-keys --with-colons /usr/share/keyrings/oisf-suricata.gpg | grep -q "^fpr:::::::::${SURICATA_PPA_KEY}:" && \
    echo "deb [signed-by=/usr/share/keyrings/oisf-suricata.gpg] https://ppa.launchpadcontent.net/oisf/suricata-8.0/ubuntu jammy main" \
        > /etc/apt/sources.list.d/oisf-suricata.list && \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tshark \
        tzdata \
        gosu \
        suricata \
        yara \
        $NDPI_PACKAGES && \
    { [ "$TARGETARCH" != "amd64" ] || dpkg-query -W -f='${Version}' ndpi > /opt/ndpi-version; } && \
    ldconfig && \
    dpkg-query -W -f='${Version}' suricata > /opt/suricata-version && \
    suricata -V | grep -q 'version 8\.' && \
    apt-get purge -y --auto-remove gnupg curl

# Fetch the Emerging Threats Open ruleset at build time (internet is available during build,
# same curl pattern as the DB-IP MMDB download below). The jammy `suricata` package does not bundle
# `suricata-update`, so we download the ET Open tarball directly and concatenate every *.rules file
# into /etc/suricata/rules/suricata.rules — the path the packaged /etc/suricata/suricata.yaml
# already references (default-rule-path: /etc/suricata/rules + `rule-files: [suricata.rules]`). ET's
# classification / reference configs are copied into /etc/suricata so rule classtypes resolve. This keeps
# signature-based detection fully offline at runtime (per the offline requirement).
#
# Rules are made world-readable so the non-root `spring` runtime user can load them.
#
# To use a newer ruleset without rebuilding, drop ET's emerging.rules.tar.gz into the mounted
# suricata-rules folder (#600, SuricataRuleset): it's test-loaded and used instead of these rules,
# whose build date the app shows next to Suricata's alerts. Rebuilding refreshes the baked-in copy.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl && \
    mkdir -p /etc/suricata/rules /tmp/etrules && \
    # The ruleset for this engine version, the path suricata-update asks for (ET serves its newest
    # compatible ruleset there): the generic open/suricata/ path is the 5.0-era set.
    SURICATA_VERSION=$(suricata -V | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p') && \
    curl -fsSL "https://rules.emergingthreats.net/open/suricata-${SURICATA_VERSION}/emerging.rules.tar.gz" \
        | tar -xz -C /tmp/etrules && \
    cat /tmp/etrules/rules/*.rules > /etc/suricata/rules/suricata.rules && \
    # Braced: a bare "|| true" here also swallowed a failed download above, leaving no rules.
    { cp /tmp/etrules/rules/*.config /etc/suricata/ 2>/dev/null || true; } && \
    test "$(grep -c '^alert' /etc/suricata/rules/suricata.rules)" -gt 10000 && \
    rm -rf /tmp/etrules && \
    date -u +%Y-%m-%d > /opt/suricata-ruleset-version && \
    # Log each TLS session's certificate and chain (#1235) and its JA4 (#599), on top of the fields
    # already read.
    # The packaged yaml ships this list commented out; the grep fails the build if a Suricata
    # upgrade moves it, rather than silently losing certificate detail.
    sed -i 's|^\( *\)#custom: \[subject, issuer, session_resumed.*\]|\1custom: [subject, issuer, serial, fingerprint, sni, version, not_before, not_after, certificate, chain, ja3, ja3s, ja4]|' /etc/suricata/suricata.yaml && \
    grep -q '^ *custom: \[subject, issuer, serial, fingerprint, sni, version, not_before, not_after, certificate, chain, ja3, ja3s, ja4\]' /etc/suricata/suricata.yaml && \
    # The PPA's yaml reads rules from suricata-update's /var/lib/suricata/rules; ours are baked into
    # /etc/suricata/rules (SuricataRuleset.BAKED_RULES). Without this Suricata 8 loads no rules and
    # still exits 0, so the grep fails the build instead.
    sed -i 's|^default-rule-path: .*|default-rule-path: /etc/suricata/rules|' /etc/suricata/suricata.yaml && \
    grep -q '^default-rule-path: /etc/suricata/rules$' /etc/suricata/suricata.yaml && \
    # Compiled Hyperscan rule groups are cached so a restarted engine skips recompiling. The packaged
    # path is under /var/lib/suricata (mode 2770, owner suricata), which the runtime user can't enter.
    sed -i 's|^\( *\)sgh-mpm-caching-path: .*|\1sgh-mpm-caching-path: /opt/suricata-cache/sgh|' /etc/suricata/suricata.yaml && \
    grep -q '^ *sgh-mpm-caching-path: /opt/suricata-cache/sgh$' /etc/suricata/suricata.yaml && \
    chmod -R a+rX /etc/suricata && \
    apt-get purge -y --auto-remove curl

# Download the DB-IP Lite City and ASN MMDBs (offline GeoIP; ASN gives who owns an address, #295).
# Published monthly at https://db-ip.com/db/download/ip-to-city-lite
# Try current month; fall back to previous month if not yet published.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl && \
    mkdir -p /app/geoip && \
    CUR_YM=$(date +%Y-%m) && \
    PREV_YM=$(date -d "$(date +%Y-%m-01) -1 month" +%Y-%m) && \
    curl -fsSL "https://download.db-ip.com/free/dbip-city-lite-${CUR_YM}.mmdb.gz" \
        | gunzip -c > /app/geoip/dbip-city-lite.mmdb \
    || curl -fsSL "https://download.db-ip.com/free/dbip-city-lite-${PREV_YM}.mmdb.gz" \
        | gunzip -c > /app/geoip/dbip-city-lite.mmdb && \
    ( curl -fsSL "https://download.db-ip.com/free/dbip-asn-lite-${CUR_YM}.mmdb.gz" \
        | gunzip -c > /app/geoip/dbip-asn-lite.mmdb \
    || curl -fsSL "https://download.db-ip.com/free/dbip-asn-lite-${PREV_YM}.mmdb.gz" \
        | gunzip -c > /app/geoip/dbip-asn-lite.mmdb ) && \
    apt-get purge -y --auto-remove curl

# Set timezone to Singapore
ENV TZ=Asia/Singapore
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

# Create a non-root user
RUN groupadd -r spring && useradd -r -g spring spring

# Create config directories owned by spring
RUN mkdir -p /app/config /app/config-defaults && chown spring:spring /app/config /app/config-defaults
# Suricata 8 caches compiled Hyperscan rule groups here (sgh-mpm-caching), so a warm-engine restart
# reuses them instead of recompiling; it must be writable by the runtime user.
RUN mkdir -p /opt/suricata-cache/sgh && chown -R spring:spring /opt/suricata-cache

# Any non-root user can run it (OpenShift's restricted policy gives a random UID in group 0): the
# directories it writes are group 0 and group-writable, as the owner's (#383). Under Docker it
# still starts as root and drops to `spring`, who owns them as before. HOME, for the JVM and the
# tools it runs, is /tmp: a random UID has no home of its own.
RUN mkdir -p /app/logs && chown spring:spring /app/logs && \
    chgrp -R 0 /app/config /app/config-defaults /app/logs /opt/suricata-cache && \
    chmod -R g=u /app/config /app/config-defaults /app/logs /opt/suricata-cache
ENV HOME=/tmp

# Copy entrypoint script and make executable while still root
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

# Copy the built JAR from build stage
COPY --from=build /app/target/*.jar app.jar

# Detection rules live in the database (#925). /app/config is still mounted (config_data) so an
# upgrade can import the old signatures.yml once (Flyway V51); nothing is seeded into it any more.

# Expose the application port
EXPOSE 8080

ENTRYPOINT ["/docker-entrypoint.sh"]

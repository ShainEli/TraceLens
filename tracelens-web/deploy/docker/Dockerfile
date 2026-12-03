# TraceLens Web images: `app` (Spring unified instance + bootstrap tool + parser CLI) and
# `web` (React static files behind nginx).
#
# Build through build.sh, which stages this context from the repository:
#   react-web/            package.json, package-lock.json, sources and public assets (no node_modules)
#   spring-import/        pom.xml and sources (no target/)
#   tools/AdminTool.java  deployment bootstrap compiled against the packaged application libraries
#   release/tracelens-parser   Linux parser CLI from Dockerfile.parser
#   nginx.conf.template + web-entrypoint.sh   served by the `web` target

ARG NODE_IMAGE=node:22-bookworm-slim
ARG MAVEN_IMAGE=maven:3.9-eclipse-temurin-17
ARG JRE_IMAGE=eclipse-temurin:17-jre
ARG NGINX_IMAGE=nginx:1.27-alpine
# Optional package mirrors for regions where the official registries are too slow.
# NPM_REGISTRY / MAVEN_MIRROR / CARGO_REGISTRY (see Dockerfile.parser) stay official when empty.
ARG NPM_REGISTRY=https://registry.npmjs.org
ARG MAVEN_MIRROR=

# ---- React static build (unified entrance, output .cache/unified) ----
FROM ${NODE_IMAGE} AS react
ARG NPM_REGISTRY
WORKDIR /src
COPY react-web/package.json react-web/package-lock.json ./
RUN npm ci --no-audit --no-fund --registry="$NPM_REGISTRY"
COPY react-web/ ./
ENV TL_UNIFIED=1 \
    NODE_OPTIONS=--max-old-space-size=3072
RUN npm run build

# ---- Spring Boot jar + bootstrap tool ----
FROM ${MAVEN_IMAGE} AS jar
ARG MAVEN_MIRROR
WORKDIR /src
RUN if [ -n "$MAVEN_MIRROR" ]; then \
      mkdir -p /root/.m2 && printf '%s\n' \
        '<settings>' \
        '  <mirrors>' \
        '    <mirror><id>build-mirror</id><mirrorOf>central</mirrorOf><url>'"$MAVEN_MIRROR"'</url></mirror>' \
        '  </mirrors>' \
        '</settings>' > /root/.m2/settings.xml; \
    fi
COPY spring-import/pom.xml ./
# The cache mount covers only the repository directory: mounting /root/.m2 itself would hide
# the settings.xml with the optional mirror that the previous step wrote next to it.
RUN --mount=type=cache,target=/root/.m2/repository mvn -B -q dependency:go-offline
COPY spring-import/src ./src
COPY tools/AdminTool.java /tools/AdminTool.java
RUN --mount=type=cache,target=/root/.m2/repository mvn -B -q package -DskipTests \
 && mkdir -p /tools/lib /tools/classes \
 && (cd /tools/lib && jar -xf /src/target/tracelens-import.jar BOOT-INF/lib \
     && mv BOOT-INF/lib/* . && rmdir BOOT-INF/lib BOOT-INF) \
 && javac -cp "/tools/lib/*" -d /tools/classes /tools/AdminTool.java

# ---- Runtime: unified instance ----
FROM ${JRE_IMAGE} AS app
RUN useradd --system --uid 10001 --home-dir /data tracelens \
 && mkdir -p /data/work-cache/tmp /opt/tracelens/bin /opt/tracelens/tools \
 && chown -R tracelens:tracelens /data /opt/tracelens
COPY --from=jar /src/target/tracelens-import.jar /opt/tracelens/tracelens-import.jar
COPY --from=jar /tools/lib /opt/tracelens/tools/lib
COPY --from=jar /tools/classes /opt/tracelens/tools/classes
COPY --chmod=0755 release/tracelens-parser /opt/tracelens/bin/tracelens-parser
ENV TL_PARSER_BIN=/opt/tracelens/bin/tracelens-parser
USER tracelens
WORKDIR /data
EXPOSE 8081
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --retries=12 \
    CMD curl -fsS http://127.0.0.1:8081/api/healthz > /dev/null || exit 1
ENTRYPOINT ["java", "-jar", "/opt/tracelens/tracelens-import.jar"]

# ---- Runtime: nginx + static files ----
FROM ${NGINX_IMAGE} AS web
COPY nginx.conf.template /etc/nginx/nginx.conf.template
COPY --chmod=0755 web-entrypoint.sh /usr/local/bin/web-entrypoint.sh
RUN rm -f /etc/nginx/conf.d/default.conf
COPY --from=react /src/.cache/unified /usr/share/nginx/html
ENTRYPOINT ["/usr/local/bin/web-entrypoint.sh"]
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=4 \
    CMD wget -q -O /dev/null http://127.0.0.1/api/healthz || exit 1

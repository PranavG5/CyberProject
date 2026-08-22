# Sentinel — passive web application security scanner
#
# Build:  docker build -t sentinel .
# Scan:   docker run --rm sentinel example.com --i-am-authorized
# UI:     docker run --rm -p 3000:3000 -e HOST=0.0.0.0 sentinel --ui
#
# Note on the UI: binding to 0.0.0.0 makes the scanner reachable from outside
# the container, which turns off local mode and with it the ability to scan
# private addresses. That is deliberate. If you need to scan the host's own
# services, use --network host and keep the bind on loopback.

FROM node:22-alpine

# The scanner has no dependencies, so there is nothing to install and no
# lockfile to honour. Copying the source is the whole build.
WORKDIR /app
COPY package.json ./
COPY bin/ ./bin/
COPY server/ ./server/
COPY public/ ./public/
COPY README.md LICENSE ./

# Run unprivileged. A tool whose job is to point out misconfiguration should
# not ship as root.
USER node

ENV PORT=3000
EXPOSE 3000

ENTRYPOINT ["node", "/app/bin/sentinel.js"]
CMD ["--help"]

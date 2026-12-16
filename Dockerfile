# clearstamp server image. Zero runtime dependencies, so there is no install step.
#
#   docker build -t clearstamp .
#   docker run -d --name clearstamp \
#     -e KRUGER_ADMIN_TOKEN="$(cat /path/to/admin-token)" \   # or use a secret, see below
#     -e KRUGER_ALLOWED_ACTORS="<actorHex>[,<actorHex>...]" \
#     -v clearstamp-data:/data -p 127.0.0.1:8080:8080 \
#     --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#     clearstamp
#
# SECRETS: the admin token (KRUGER_ADMIN_TOKEN, 16+ chars) MUST be supplied at run time via the
# environment or an orchestrator secret. It is never baked into the image and the CLI refuses to
# take it from a command-line flag. Do not put it in a Dockerfile ENV/ARG line.
#
# ALLOWED ACTORS: the server refuses to start without an allowlist. Provide it with the KRUGER_ALLOWED_ACTORS environment
# variable (comma-separated 64-char lowercase hex actor ids) or with --allow <actorHex> arguments after the image name.
# The default CMD deliberately does NOT pass --open-registration (that would let anyone append and fill the disk). If you
# really want an open server, override CMD with: --port 8080 --open-registration
#
# The server speaks plain HTTP. Put a TLS-terminating reverse proxy in front of it and publish the
# port only on a trusted interface (as above, 127.0.0.1) unless you know what you are doing.
# PRODUCTION: pin the base image by digest (FROM node:22-alpine@sha256:<digest>) so builds are reproducible and a moved tag
# cannot change what you run. The digest is deliberately not hard-coded here; look it up for your build and update it regularly.
FROM node:22-alpine

# tini runs as PID 1: it forwards SIGTERM/SIGINT to node and reaps zombies, so `docker stop` shuts the server down cleanly
# (the lock file is released and the next start does not find a stale lock).
RUN apk add --no-cache tini

ENV NODE_ENV=production
WORKDIR /app

# Only what the CLI and server need: no tests, docs, examples or dev files.
COPY package.json ./
COPY bin ./bin
COPY src ./src

# /data is the only writable path (blocks.jsonl, pending.wal, lock). The root FS can be read-only.
RUN mkdir -p /data && chown node:node /data && chmod 700 /data
USER node
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8080/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"

ENTRYPOINT ["/sbin/tini", "--", "node", "bin/clearstamp.js", "serve", "--data-dir", "/data", "--host", "0.0.0.0"]
# Override CMD for extra flags (keep --port in sync with HEALTHCHECK/EXPOSE), e.g.
#   --port 8080 --allow <actorHex> --auto-seal-ms 60000 --trust-proxy
# or set KRUGER_ALLOWED_ACTORS and keep the default.
CMD ["--port", "8080"]

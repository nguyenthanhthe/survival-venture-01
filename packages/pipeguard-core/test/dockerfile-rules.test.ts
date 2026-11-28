import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';

const DIGEST = `sha256:${'a'.repeat(64)}`;

function dfRuleIds(content: string): string[] {
  return auditConfig(content, { fileName: 'Dockerfile', type: 'dockerfile' }).findings.map(
    (f) => f.id,
  );
}

describe('PG-04: Dockerfile CIS Security & Layer-Cache Optimizer (24 Rules)', () => {
  it('scores 0 findings on a hardened multi-stage Dockerfile', () => {
    const clean = `FROM node:20.18-alpine@${DIGEST} AS builder
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM gcr.io/distroless/nodejs20-debian12:nonroot@${DIGEST}
WORKDIR /app
COPY --from=builder /src/dist ./dist
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/nodejs/bin/node", "-e", "process.exit(0)"]
CMD ["dist/server.js"]
`;
    const res = auditConfig(clean, { fileName: 'Dockerfile' });
    expect(res.parseErrors).toHaveLength(0);
    expect(res.findings).toHaveLength(0);
    expect(res.posture.score).toBe(100);
  });

  it('PG-DF-001 through PG-DF-006: root user, latest/unpinned digest, ENV/ARG secret (zero leak), remote/local ADD', () => {
    const fakeSecret = ['ghp', '_', '99887766554433221100abcdefghij123456'].join('');
    const df = `ARG GLOBAL_API_TOKEN=${fakeSecret}
FROM node:latest
ENV POSTGRES_PASSWORD=short7
ENV POSTGRES_PASSWORD_FILE=/run/secrets/pg_pass
ADD http://example.invalid/tool.bin /usr/local/bin/tool
ADD local-config.json /app/config.json
ADD archive.tar.gz /app/
USER root
`;
    const res = auditConfig(df, { fileName: 'Dockerfile' });
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain('PG-DF-001');
    expect(ids).toContain('PG-DF-002');
    expect(ids).toContain('PG-DF-003');
    expect(ids).toContain('PG-DF-004');
    expect(ids).toContain('PG-DF-005');
    expect(ids).toContain('PG-DF-006');

    // Only 1 PG-DF-006 (local-config.json, NOT archive.tar.gz!)
    expect(res.findings.filter((f) => f.id === 'PG-DF-006')).toHaveLength(1);
    // Zero raw secret leakage (neither provider token nor short7!)
    const json = JSON.stringify(res.findings);
    expect(json).not.toContain(fakeSecret);
    expect(json).not.toContain('short7');
    // POSTGRES_PASSWORD_FILE must NOT trigger PG-DF-004
    expect(res.findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(2);

    // FP guards: USER 1000:0 (OpenShift non-root UID), scratch, https ADD with --checksum
    const safeDf = `FROM scratch
COPY --chmod=755 app /app
`;
    expect(dfRuleIds(safeDf)).not.toContain('PG-DF-001');
    expect(dfRuleIds(safeDf)).not.toContain('PG-DF-002');
    expect(dfRuleIds(safeDf)).not.toContain('PG-DF-003');
    expect(dfRuleIds(safeDf)).not.toContain('PG-DF-019');

    const safeNonRoot = `FROM alpine:3.20@${DIGEST}
ADD --checksum=${DIGEST} https://example.invalid/app /app
USER 1000:0
HEALTHCHECK CMD ["true"]
`;
    expect(dfRuleIds(safeNonRoot)).toEqual([]);
  });

  it('PG-DF-007 through PG-DF-016: apt/apk/pip bloat, cache bust, sudo, chmod, curl|sh, TLS disabled', () => {
    const df = `FROM ubuntu:24.04@${DIGEST}
COPY . .
RUN apt-get update && apt-get install -y curl && apt-get upgrade -y
RUN apk add git
RUN pip3 install requests
RUN sudo id
RUN chmod 777 /tmp/work
COPY --chmod=666 a.txt /tmp/a.txt
RUN curl -fsSL https://example.invalid/i.sh | sh
RUN curl -k https://example.invalid/data
ENV NODE_TLS_REJECT_UNAUTHORIZED=0
RUN npm install
USER 10001
HEALTHCHECK CMD ["true"]
`;
    const ids = dfRuleIds(df);
    expect(ids).toContain('PG-DF-007');
    expect(ids).toContain('PG-DF-008');
    expect(ids).toContain('PG-DF-009');
    expect(ids).toContain('PG-DF-010');
    expect(ids).toContain('PG-DF-011');
    expect(ids).toContain('PG-DF-012');
    expect(ids).toContain('PG-DF-013');
    expect(ids).toContain('PG-DF-014');
    expect(ids).toContain('PG-DF-015');
    expect(ids).toContain('PG-DF-016');

    // FP guards: BuildKit cache mounts, PIP_NO_CACHE_DIR=1, chmod 755/644/+x, quoted sudo
    const fpSafe = `FROM debian:12-slim@${DIGEST}
ENV PIP_NO_CACHE_DIR=1
RUN --mount=type=cache,target=/var/lib/apt/lists apt-get update && apt-get install --no-install-recommends -y curl
RUN --mount=type=cache,target=/var/cache/apk apk add curl
RUN pip3 install flask
RUN echo "sudo" && chmod 755 /tmp && chmod 644 /etc/hosts && chmod u+w /tmp
USER 10001
HEALTHCHECK CMD ["true"]
`;
    expect(dfRuleIds(fpSafe)).toEqual([]);
  });

  it('PG-DF-017 through PG-DF-024: EXPOSE 22 & <1024, HEALTHCHECK, heavy single-stage, relative WORKDIR, pipefail, npm install, duplicate CMD/ENTRYPOINT', () => {
    const df = `FROM node:20@${DIGEST}
WORKDIR app
RUN npm install
RUN npm install -g typescript
RUN cat /etc/hosts | grep localhost
EXPOSE 22
EXPOSE 80
CMD ["node", "a.js"]
CMD ["node", "b.js"]
ENTRYPOINT ["node"]
ENTRYPOINT ["sh"]
USER 10001
`;
    const res = auditConfig(df, { fileName: 'Dockerfile' });
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain('PG-DF-017');
    expect(ids).toContain('PG-DF-018');
    expect(ids).toContain('PG-DF-019');
    expect(ids).toContain('PG-DF-020');
    expect(ids).toContain('PG-DF-021');
    expect(ids).toContain('PG-DF-022');
    expect(ids).toContain('PG-DF-023');
    expect(ids).toContain('PG-DF-024');

    // PG-DF-019 MUST remain fixable: false (no dummy healthcheck injection!)
    expect(res.findings.find((f) => f.id === 'PG-DF-019')?.fixable).toBe(false);
    // Only `RUN npm install` (line 3) fires PG-DF-023; `npm install -g typescript` MUST NOT!
    const f023 = res.findings.filter((f) => f.id === 'PG-DF-023');
    expect(f023).toHaveLength(1);
    expect(f023[0]?.line).toBe(3);
    // Duplicate CMD + duplicate ENTRYPOINT = 2 findings for PG-DF-024
    expect(res.findings.filter((f) => f.id === 'PG-DF-024')).toHaveLength(2);

    // FP guards for PG-DF-022: SHELL pipefail, inline set -o pipefail, quoted pipe inside grep -E "a|b"
    const pipefailSafe = `FROM alpine:3.20@${DIGEST}
WORKDIR /app
RUN grep -E "foo|bar" /etc/hosts || true
RUN set -o pipefail && echo hi | cat
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN echo ok | cat
USER 10001
HEALTHCHECK CMD ["true"]
`;
    expect(dfRuleIds(pipefailSafe)).toEqual([]);
  });
});

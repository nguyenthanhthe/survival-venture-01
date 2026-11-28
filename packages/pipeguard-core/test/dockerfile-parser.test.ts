import { describe, expect, it } from 'vitest';
import { parseDockerfile } from '../src/parsers/dockerfile.js';

describe('PG-01: BuildKit-Aware Dockerfile Lexer & Multi-Stage AST Parser', () => {
  it('parses directives, custom backtick escape, global ARG resolution, and port-safe multi-stage FROM', () => {
    const df = `# syntax=docker/dockerfile:1.7
# escape=\`
ARG BASE_TAG=20.18-alpine
FROM --platform=linux/amd64 localhost:5000/org/node:\${BASE_TAG}@sha256:${'a'.repeat(64)} AS Builder
WORKDIR /src
RUN echo one \`
  # comment inside continuation
  && echo two

FROM builder AS runtime
USER 10001:10001
CMD ["node", "index.js"]
`;
    const parsed = parseDockerfile(df);
    expect(parsed.errors).toHaveLength(0);
    expect(parsed.escapeChar).toBe('`');
    expect(parsed.directives).toHaveLength(2);
    expect(parsed.directives[0]?.name).toBe('syntax');
    expect(parsed.directives[1]?.name).toBe('escape');
    expect(parsed.globalArgs).toHaveLength(1);
    expect(parsed.stages).toHaveLength(2);

    const s0 = parsed.stages[0]!;
    expect(s0.platform).toBe('linux/amd64');
    expect(s0.imageName).toBe('localhost:5000/org/node');
    expect(s0.imageTag).toBe('20.18-alpine');
    expect(s0.imageDigest).toBe(`sha256:${'a'.repeat(64)}`);
    expect(s0.alias).toBe('builder');
    expect(s0.isFinalStage).toBe(false);

    const runInstr = s0.instructions.find((i) => i.keyword === 'RUN')!;
    expect(runInstr.location.line).toBe(6);
    expect(runInstr.location.endLine).toBe(8);
    expect(runInstr.argsAfterFlags).toContain('echo one');
    expect(runInstr.argsAfterFlags).toContain('echo two');
    expect(runInstr.argsAfterFlags).not.toContain('comment inside continuation');

    const s1 = parsed.stages[1]!;
    expect(s1.isStageAlias).toBe(true);
    expect(s1.parentStageIndex).toBe(0);
    expect(s1.isFinalStage).toBe(true);
    expect(s1.effectiveUser?.value).toBe('10001:10001');

    const cmdInstr = s1.instructions.find((i) => i.keyword === 'CMD')!;
    expect(cmdInstr.form).toBe('exec');
    expect(cmdInstr.execArgs).toEqual(['node', 'index.js']);
  });

  it('parses single and multiple heredocs (<<EOF, <<-EOF, <<\'EOF\') and ignores <<< here-strings & quoted <<EOF', () => {
    const df = `FROM alpine:3.20
RUN <<'SCRIPT'
echo "not a Dockerfile instruction"
FROM fake:latest
SCRIPT
RUN <<-TABBED
\techo "tab stripped"
\tTABBED
COPY <<A <<B /dest/
file A content
A
file B content
B
RUN echo "<<EOF" && cat <<< "here-string"
`;
    const parsed = parseDockerfile(df);
    expect(parsed.errors).toHaveLength(0);
    // Only 1 real FROM stage (FROM inside heredoc was NOT parsed as a stage!)
    expect(parsed.stages).toHaveLength(1);
    const instrs = parsed.stages[0]!.instructions;
    expect(instrs.map((i) => i.keyword)).toEqual(['FROM', 'RUN', 'RUN', 'COPY', 'RUN']);

    const h1 = instrs[1]!;
    expect(h1.form).toBe('heredoc');
    expect(h1.heredocs).toHaveLength(1);
    expect(h1.heredocs[0]?.quoted).toBe(true);
    expect(h1.heredocs[0]?.body).toContain('FROM fake:latest');
    expect(h1.location.line).toBe(2);
    expect(h1.location.endLine).toBe(5);

    const h2 = instrs[2]!;
    expect(h2.heredocs[0]?.stripTabs).toBe(true);
    expect(h2.heredocs[0]?.body).toBe('echo "tab stripped"');

    const h3 = instrs[3]!;
    expect(h3.heredocs).toHaveLength(2);
    expect(h3.heredocs[0]?.delimiter).toBe('A');
    expect(h3.heredocs[1]?.delimiter).toBe('B');

    const h4 = instrs[4]!;
    expect(h4.form).toBe('shell');
    expect(h4.heredocs).toHaveLength(0);
  });

  it('reports graceful diagnostics on unterminated heredoc, unknown instruction, and malformed exec JSON', () => {
    const malformed = `FROM alpine:3.20
CMD ['node', 'app.js']
BOGUS_CMD foo
RUN <<EOF
echo unclosed
`;
    const parsed = parseDockerfile(malformed);
    expect(parsed.errors.length).toBeGreaterThanOrEqual(2);
    expect(parsed.errors.some((e) => e.message.includes('BOGUS_CMD'))).toBe(true);
    expect(parsed.errors.some((e) => e.message.includes('Unterminated heredoc'))).toBe(true);
    expect(parsed.diagnostics.some((d) => d.severity === 'warning' && d.message.includes('exec-form'))).toBe(true);
  });
});

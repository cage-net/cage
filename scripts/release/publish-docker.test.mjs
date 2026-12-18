// Tests for Stage 4 OCI archive verification, push without docker build/run, and monotonic tag promotion.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

const script = resolve('scripts/release/publish-docker.sh')
const commit = 'a'.repeat(40)
const digest = `sha256:${'b'.repeat(64)}`

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'cage-docker-publish-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'bin'))
  writeFileSync(join(root, 'bin/docker'), '#!/usr/bin/env bash\nprintf "docker %s\\n" "$*" >> "$CALL_LOG"\n', { mode: 0o755 })
  writeFileSync(
    join(root, 'bin/skopeo'),
    `#!/usr/bin/env bash\nprintf "skopeo %s\\n" "$*" >> "$CALL_LOG"\nwhile [[ $# -gt 0 ]]; do\n  if [[ $1 == --digestfile ]]; then printf "%s\\n" "$MOCK_DIGEST" > "$2"; shift 2; else shift; fi\ndone\n`,
    { mode: 0o755 },
  )
  for (const variant of ['full', 'slim', 'agent']) {
    const archiveName = `${variant}.oci.tar`
    const archiveBytes = Buffer.from(`oci-archive-${variant}`)
    writeFileSync(join(root, archiveName), archiveBytes)
    writeFileSync(join(root, `${variant}.json`), JSON.stringify({
      schema: 1,
      variant,
      image: 'ghcr.io/example/cage',
      digest,
      commit,
      archive: archiveName,
      archiveSha256: createHash('sha256').update(archiveBytes).digest('hex'),
    }))
  }
  const log = join(root, 'calls.log')
  writeFileSync(log, '')
  const run = (phase, tag = 'v1.2.3', extraEnv = {}) => spawnSync('bash', [script, phase, root], {
    encoding: 'utf8',
    env: {
      ...process.env,
      PATH: `${join(root, 'bin')}:${process.env.PATH}`,
      CALL_LOG: log,
      MOCK_DIGEST: digest,
      CAGE_OCI_TOOL: 'skopeo',
      GITHUB_REPOSITORY: 'Example/Cage',
      GITHUB_SHA: commit,
      GITHUB_REF_NAME: tag,
      ...extraEnv,
    },
  })
  return { root, run, calls: () => readFileSync(log, 'utf8').trim().split('\n').filter(Boolean) }
}

test('push phase verifies OCI archive SHA-256 and pushes immutable digest without docker build/run', t => {
  const f = fixture(t)
  const result = f.run('push')
  assert.equal(result.status, 0, result.stderr)
  const calls = f.calls()
  assert.equal(calls.length, 3)
  assert.ok(calls.every(c => c.startsWith('skopeo copy --preserve-digests')))
  assert.equal(calls.some(c => c.includes('docker build') || c.includes('docker run')), false)
})

test('tampered OCI archive aborts push before any registry call', t => {
  const f = fixture(t)
  writeFileSync(join(f.root, 'slim.oci.tar'), 'corrupted-oci')
  const result = f.run('push')
  assert.notEqual(result.status, 0)
  assert.deepEqual(f.calls(), [])
})

test('version promotion uses verified digests and does not move default tags', t => {
  const f = fixture(t)
  const result = f.run('versions')
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(f.calls(), ['', '-slim', '-agent'].map(suffix =>
    `docker buildx imagetools create --prefer-index=false --tag ghcr.io/example/cage:v1.2.3${suffix} --tag ghcr.io/example/cage:sha-${commit}${suffix} ghcr.io/example/cage@${digest}`,
  ))
})

test('default tags are updated only for monotonic stable releases', t => {
  const f = fixture(t)
  const prerelease = f.run('defaults', 'v1.2.3-rc.1')
  assert.equal(prerelease.status, 0, prerelease.stderr)
  assert.deepEqual(f.calls(), [])

  const olderStable = f.run('defaults', 'v1.1.0', { CAGE_PROMOTE_DEFAULTS: 'false' })
  assert.equal(olderStable.status, 0, olderStable.stderr)
  assert.deepEqual(f.calls(), [])

  const stable = f.run('defaults', 'v1.2.3')
  assert.equal(stable.status, 0, stable.stderr)
  assert.deepEqual(f.calls(), ['latest', 'slim', 'agent'].map(tag =>
    `docker buildx imagetools create --prefer-index=false --tag ghcr.io/example/cage:${tag} ghcr.io/example/cage@${digest}`,
  ))
})

test('invalid metadata prevents all tag changes', t => {
  const f = fixture(t)
  for (const invalid of [
    { schema: 1, variant: 'agent', image: 'ghcr.io/other/cage', digest, commit },
    { schema: 1, variant: 'agent', image: 'ghcr.io/example/cage', digest, commit: 'c'.repeat(40) },
    { schema: 1, variant: 'agent', image: 'ghcr.io/example/cage', digest: 'latest', commit },
    { schema: 2, variant: 'agent', image: 'ghcr.io/example/cage', digest, commit },
  ]) {
    writeFileSync(join(f.root, 'agent.json'), JSON.stringify(invalid))
    const result = f.run('versions')
    assert.notEqual(result.status, 0)
    assert.deepEqual(f.calls(), [])
  }
})

test('CAGE_DOCKER_VARIANTS allows publishing full and slim without agent', t => {
  const f = fixture(t)
  rmSync(join(f.root, 'agent.json'))
  rmSync(join(f.root, 'agent.oci.tar'))
  const result = f.run('all', 'v1.2.3', { CAGE_DOCKER_VARIANTS: 'full slim' })
  assert.equal(result.status, 0, result.stderr)
  const calls = f.calls()
  assert.equal(calls.filter(c => c.startsWith('skopeo copy')).length, 2)
  assert.equal(calls.some(c => c.includes('agent')), false)

  const invalid = f.run('versions', 'v1.2.3', { CAGE_DOCKER_VARIANTS: 'full bogus' })
  assert.notEqual(invalid.status, 0)
})

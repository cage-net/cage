import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { copyGeoBundle, extractGeoDirArg, resolveGeoBundle } from './geo.mjs'

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'cage-geo-test-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('extractGeoDirArg strips --geo-dir forms and rejects missing values', () => {
  assert.deepEqual(extractGeoDirArg(['--ci', '--geo-dir', '/tmp/geo', '--bundles', 'deb']), {
    geoDir: '/tmp/geo',
    restArgs: ['--ci', '--bundles', 'deb'],
  })
  assert.deepEqual(extractGeoDirArg(['--geo-dir=/tmp/geo', '--app-only']), {
    geoDir: '/tmp/geo',
    restArgs: ['--app-only'],
  })
  assert.deepEqual(extractGeoDirArg(['--app-only']), {
    geoDir: undefined,
    restArgs: ['--app-only'],
  })
  assert.throws(() => extractGeoDirArg(['--geo-dir']), /Missing value for --geo-dir/)
  assert.throws(() => extractGeoDirArg(['--geo-dir', '--app-only']), /Missing value for --geo-dir/)
  assert.throws(() => extractGeoDirArg(['--geo-dir=']), /Missing value for --geo-dir/)
})

test('resolveGeoBundle returns null when unset or empty', () => {
  assert.equal(resolveGeoBundle(undefined, {}), null)
  assert.equal(resolveGeoBundle('', { CAGE_BUNDLE_GEO_DIR: '   ' }), null)
})

test('resolveGeoBundle normalizes aliases, copies allowlisted files, and clears stale targets', () => {
  withTempDir((dir) => {
    const dst = join(dir, 'dst')
    withTempDir((geoSrc) => {
      writeFileSync(join(geoSrc, 'country.mmdb'), 'ip-data')
      writeFileSync(join(geoSrc, 'geosite.dat'), 'site-data')
      writeFileSync(join(geoSrc, 'GeoLite2-ASN.mmdb'), 'asn-data')
      writeFileSync(join(geoSrc, 'LICENSE.txt'), 'MIT')
      writeFileSync(join(geoSrc, 'NOTICE'), 'Attribution')
      writeFileSync(join(geoSrc, 'README.md'), 'ignored')

      const bundle = resolveGeoBundle(undefined, { CAGE_BUNDLE_GEO_DIR: geoSrc })
      assert.ok(bundle)
      assert.deepEqual(
        bundle.dataFiles.map((f) => f.name),
        ['asn.mmdb', 'geoip.mmdb', 'geosite.dat'],
      )
      assert.equal(bundle.licenseFile?.name, 'LICENSE')
      assert.equal(bundle.noticeFile?.name, 'NOTICE')

      const copied = copyGeoBundle(bundle, dst)
      assert.deepEqual(copied, ['asn.mmdb', 'geoip.mmdb', 'geosite.dat', 'LICENSE', 'NOTICE'])
      assert.deepEqual(readdirSync(dst).sort(), ['LICENSE', 'NOTICE', 'asn.mmdb', 'geoip.mmdb', 'geosite.dat'])
      assert.equal(readFileSync(join(dst, 'geoip.mmdb'), 'utf8'), 'ip-data')

      // Passing null removes stale files from a previous run.
      assert.deepEqual(copyGeoBundle(null, dst), [])
      assert.throws(() => readdirSync(dst))
    })
  })
})

test('resolveGeoBundle fails closed on missing, empty, ambiguous, or symlinked inputs', () => {
  withTempDir((dir) => {
    assert.throws(() => resolveGeoBundle(join(dir, 'missing'), {}), /does not exist/)

    withTempDir((d) => {
      writeFileSync(join(d, 'LICENSE'), 'MIT')
      assert.throws(() => resolveGeoBundle(d, {}), /No recognized GeoData files/)
    })

    withTempDir((d) => {
      writeFileSync(join(d, 'geosite.dat'), '')
      assert.throws(() => resolveGeoBundle(d, {}), /is empty/)
    })

    withTempDir((d) => {
      writeFileSync(join(d, 'geoip.mmdb'), 'a')
      writeFileSync(join(d, 'country.mmdb'), 'b')
      assert.throws(() => resolveGeoBundle(d, {}), /Ambiguous GeoData input/)
    })

    withTempDir((d) => {
      const target = join(dir, 'outside.mmdb')
      writeFileSync(target, 'data')
      symlinkSync(target, join(d, 'geoip.mmdb'))
      assert.throws(() => resolveGeoBundle(d, {}), /must not be a symlink/)
    })
  })
})

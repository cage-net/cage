import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  extractNetFilterDirArg,
  loadVendorInputs,
  netFilterLicenseStagePath,
  resolveNetFilterBundle,
  verifyNetFilterMembers,
} from './netfilter-sdk.mjs'

function syntheticPe64() {
  const eLfanew = 0x80
  const optSize = 240
  const pe = Buffer.alloc(0x600)
  pe.write('MZ', 0, 'ascii')
  pe.writeUInt32LE(eLfanew, 0x3c)
  pe.write('PE\0\0', eLfanew, 'ascii')
  pe.writeUInt16LE(0x8664, eLfanew + 4)
  pe.writeUInt16LE(1, eLfanew + 6)
  pe.writeUInt16LE(optSize, eLfanew + 20)
  const opt = eLfanew + 24
  pe.writeUInt16LE(0x20b, opt)
  pe.writeUInt32LE(16, opt + 108)
  pe.write('.text', opt + optSize, 'ascii')
  pe.writeUInt32LE(256, opt + optSize + 16)
  pe.writeUInt32LE(0x400, opt + optSize + 20)
  return pe
}

test('extractNetFilterDirArg parses flag forms and rejects missing values', () => {
  assert.deepEqual(extractNetFilterDirArg(['--preview', '--netfilter-dir', 'C:\\nf', '--fast']), {
    netfilterDir: 'C:\\nf',
    restArgs: ['--preview', '--fast'],
  })
  assert.deepEqual(extractNetFilterDirArg(['--netfilter-dir=C:\\nf']), {
    netfilterDir: 'C:\\nf',
    restArgs: [],
  })
  assert.throws(() => extractNetFilterDirArg(['--netfilter-dir']), /Missing value for --netfilter-dir/)
  assert.throws(() => extractNetFilterDirArg(['--netfilter-dir', '--fast']), /Missing value for --netfilter-dir/)
  assert.throws(() => extractNetFilterDirArg(['--netfilter-dir=']), /Missing value for --netfilter-dir/)
})

test('vendor-inputs omits default NetFilter evaluation SDK downloads and verifies explicit local components', t => {
  const vendor = loadVendorInputs()
  assert.equal(vendor.netfilterSdk, undefined)

  const dir = mkdtempSync(join(tmpdir(), 'cage-nfsdk-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const pe = syntheticPe64()
  const api = join(dir, 'nfapi.dll')
  const driver = join(dir, 'netfilter2.sys')
  const license = join(dir, 'license.rtf')
  writeFileSync(api, pe)
  writeFileSync(driver, pe)
  writeFileSync(license, 'rtf')

  let sigChecks = 0
  const verified = verifyNetFilterMembers({ api, driver, license }, { verifyDriverSignature: () => { sigChecks++ } })
  assert.equal(sigChecks, 1)
  assert.equal(verified.licenseStagePath, 'licenses/netfilter.rtf')

  const verifiedNoLicense = verifyNetFilterMembers({ api, driver }, { verifyDriverSignature: () => { sigChecks++ } })
  assert.equal(sigChecks, 2)
  assert.equal(verifiedNoLicense.license, null)
  assert.equal(verifiedNoLicense.licenseStagePath, null)

  assert.equal(netFilterLicenseStagePath('LICENSE.txt'), 'licenses/netfilter.txt')

  const nonPe = join(dir, 'not-pe.dll')
  writeFileSync(nonPe, 'plain-text')
  assert.throws(
    () => verifyNetFilterMembers({ api: nonPe, driver, license }, { verifyDriverSignature: () => {} }),
    /not a valid PE/,
  )
  assert.throws(
    () => verifyNetFilterMembers({ api: join(dir, 'missing.dll'), driver, license }, { verifyDriverSignature: () => {} }),
    /Missing NetFilter SDK component/,
  )
})

test('resolveNetFilterBundle handles flat folders, unpacked SDK layout, optional license, and rejects invalid inputs', t => {
  assert.equal(resolveNetFilterBundle(undefined, {}), null)
  assert.equal(resolveNetFilterBundle('', { CAGE_BUNDLE_NETFILTER_DIR: '  ' }), null)

  const root = mkdtempSync(join(tmpdir(), 'cage-nfdir-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))

  // Flat directory with cage_nf2.sys and LICENSE.txt
  const flat = join(root, 'flat')
  mkdirSync(flat)
  writeFileSync(join(flat, 'nfapi.dll'), 'dll')
  writeFileSync(join(flat, 'cage_nf2.sys'), 'sys')
  writeFileSync(join(flat, 'LICENSE.txt'), 'license')
  const flatBundle = resolveNetFilterBundle(undefined, { CAGE_BUNDLE_NETFILTER_DIR: flat })
  assert.equal(flatBundle.api, join(flat, 'nfapi.dll'))
  assert.equal(flatBundle.driver, join(flat, 'cage_nf2.sys'))
  assert.equal(flatBundle.license, join(flat, 'LICENSE.txt'))
  assert.equal(flatBundle.licenseStagePath, 'licenses/netfilter.txt')

  // Unpacked SDK layout without license
  const sdk = join(root, 'sdk')
  mkdirSync(join(sdk, 'wfp/bin/release_c_api/x64'), { recursive: true })
  mkdirSync(join(sdk, 'wfp/bin/driver/x64'), { recursive: true })
  writeFileSync(join(sdk, 'wfp/bin/release_c_api/x64/nfapi.dll'), 'dll')
  writeFileSync(join(sdk, 'wfp/bin/driver/x64/netfilter2.sys'), 'sys')
  const sdkBundle = resolveNetFilterBundle(sdk, {})
  assert.equal(sdkBundle.api, join(sdk, 'wfp/bin/release_c_api/x64/nfapi.dll'))
  assert.equal(sdkBundle.driver, join(sdk, 'wfp/bin/driver/x64/netfilter2.sys'))
  assert.equal(sdkBundle.license, null)
  assert.equal(sdkBundle.licenseStagePath, null)

  // Missing directory / incomplete / ambiguous / symlink fail closed
  assert.throws(() => resolveNetFilterBundle(join(root, 'missing'), {}), /does not exist/)

  const partial = join(root, 'partial')
  mkdirSync(partial)
  writeFileSync(join(partial, 'nfapi.dll'), 'dll')
  assert.throws(() => resolveNetFilterBundle(partial, {}), /must contain both nfapi\.dll and netfilter2\.sys/)

  const ambig = join(root, 'ambig')
  mkdirSync(ambig)
  writeFileSync(join(ambig, 'nfapi.dll'), 'dll')
  writeFileSync(join(ambig, 'netfilter2.sys'), 'sys')
  writeFileSync(join(ambig, 'cage_nf2.sys'), 'sys2')
  assert.throws(() => resolveNetFilterBundle(ambig, {}), /Ambiguous NetFilter driver/)

  const linked = join(root, 'linked')
  mkdirSync(linked)
  symlinkSync(join(flat, 'nfapi.dll'), join(linked, 'nfapi.dll'))
  writeFileSync(join(linked, 'netfilter2.sys'), 'sys')
  assert.throws(() => resolveNetFilterBundle(linked, {}), /must not be a symlink/)
})

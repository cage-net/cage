// Generate land dot-matrix runs and country/region centroids for the route map into src/lib/globe-data.json.
// Dependencies are not installed with the app; install them in a temporary directory first:
//   npm i world-atlas@2.0.2 topojson-client@3.1.0 d3-geo@3.1.1 i18n-iso-countries@7.14.0
// Then run: node scripts/globe-data.mjs <temp-dir>
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const desktop = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const deps = process.argv[2]
if (!deps) throw new Error('Dependency directory path is required')
const require = createRequire(join(resolve(deps), 'package.json'))
const { feature } = require('topojson-client')
const { geoContains, geoArea, geoCentroid } = require('d3-geo')
const iso = require('i18n-iso-countries')
const atlas = (file) => JSON.parse(readFileSync(require.resolve(`world-atlas/${file}`), 'utf8'))

const STEP = 1.5
const FROM = -84
const landTopology = atlas('land-110m.json')
const land = feature(landTopology, landTopology.objects.land)

/** Record run-length encoded land segments per latitude row; count returns the number of points in a row. */
function landRows(count) {
  const rows = []
  for (let lat = FROM; lat <= -FROM + 1e-9; lat += STEP) {
    const total = count(lat)
    const runs = []
    let start = -1
    for (let index = 0; index <= total; index++) {
      const inside = index < total && geoContains(land, [-180 + (index * 360) / total, lat])
      if (inside && start < 0) start = index
      if (!inside && start >= 0) {
        runs.push(start, index - start)
        start = -1
      }
    }
    rows.push(runs)
  }
  return rows
}

// Spherical dot rows match longitudinal and latitudinal spacing for uniform density; flat rows use equal point counts for a regular grid.
const rows = landRows((lat) => Math.round((360 * Math.cos((lat * Math.PI) / 180)) / STEP))
const flatRows = landRows(() => Math.round(360 / STEP))

// Use the largest polygon's centroid so overseas territories or distant islands do not skew the position.
const round = (value) => Math.round(value * 10) / 10
const centers = {}
const countryTopology = atlas('countries-50m.json')
for (const country of feature(countryTopology, countryTopology.objects.countries).features) {
  const code = country.id && iso.numericToAlpha2(country.id)
  if (!code) continue
  const { geometry } = country
  const polygons = geometry.type === 'MultiPolygon'
    ? geometry.coordinates.map((coordinates) => ({ type: 'Polygon', coordinates }))
    : [geometry]
  const main = polygons.reduce((largest, polygon) => (geoArea(polygon) > geoArea(largest) ? polygon : largest))
  centers[code] = geoCentroid(main).map(round)
}

// Supplement regions omitted from the atlas using their capital coordinates.
Object.assign(centers, {
  BQ: [-68.3, 12.2], CC: [96.8, -12.2], CX: [105.7, -10.5], GF: [-53.1, 4.9], GI: [-5.4, 36.1], GP: [-61.6, 16.2],
  MQ: [-61.0, 14.6], RE: [55.5, -21.1], SJ: [15.6, 78.2], TK: [-171.8, -9.2], TV: [179.2, -8.5], YT: [45.2, -12.8],
})

const known = JSON.parse(readFileSync(join(desktop, 'src/lib/country-data.json'), 'utf8')).map((country) => country.code)
const missing = known.filter((code) => !centers[code])
if (missing.length) console.warn(`Missing coordinates for regions: ${missing.join(' ')}`)
writeFileSync(join(desktop, 'src/lib/globe-data.json'), `${JSON.stringify({ step: STEP, from: FROM, rows, flatRows, centers })}\n`)

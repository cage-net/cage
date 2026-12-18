import { flatLandDots, landDots } from '@/lib/route-map'

export const FLAT_NORTH = 84
export const FLAT_SOUTH = -58
export const LAT_LINES = [-30, 0, 30, 60]
export const LNG_LINES = [-150, -120, -90, -60, -30, 0, 30, 60, 90, 120, 150, 180]
export const D2R = Math.PI / 180

export type LandProjection =
  | { view: 'flat'; center: number; offsetY: number; scale: number }
  | { view: 'globe'; rotation: [number, number]; radius: number }

type LandPalette = {
  dotRgb: [number, number, number]
  mutedRgb: [number, number, number]
  isDark: boolean
}

const VERTEX_SHADER = /* glsl */ `#version 300 es
precision highp float;
layout(location = 0) in vec3 a_position;
uniform vec2 u_size;
uniform vec4 u_view;
uniform float u_radius;
uniform float u_pointSize;
out float v_depth;

void main() {
  vec2 offset;
  if (u_radius < 0.0) {
    // Horizontal grid endpoints are already relative longitudes, avoiding wraparound at left/right map edges.
    float lng = a_position.z > 0.0 ? a_position.x : mod(a_position.x - u_view.x + 180.0, 360.0) - 180.0;
    offset = vec2(lng, a_position.y - ${(FLAT_NORTH + FLAT_SOUTH) / 2}.0) * u_view.z;
    offset.y -= u_view.y;
    v_depth = 1.0;
  } else {
    float x = a_position.x * u_view.y - a_position.y * u_view.x;
    float y = a_position.y * u_view.y + a_position.x * u_view.x;
    offset = vec2(y, a_position.z * u_view.w - x * u_view.z) * u_radius;
    v_depth = a_position.z * u_view.z + x * u_view.w;
  }
  gl_Position = vec4(offset * 2.0 / u_size, 0.0, 1.0);
  gl_PointSize = u_pointSize;
}
`

const FRAGMENT_SHADER = /* glsl */ `#version 300 es
precision highp float;
uniform vec4 u_color;
uniform float u_radius;
uniform bool u_round;
in float v_depth;
out vec4 outColor;

void main() {
  if (v_depth <= 0.0) discard;
  float alpha = u_color.a;
  if (u_round) {
    float r = length(gl_PointCoord - 0.5);
    float aa = fwidth(r);
    alpha *= 1.0 - smoothstep(0.46 - aa, 0.46 + aa, r);
  }
  if (u_radius >= 0.0) alpha *= 0.15 + 0.6 * v_depth;
  outColor = vec4(u_color.rgb, alpha);
}
`

function compileShader(gl: WebGL2RenderingContext, type: number, source: string) {
  const shader = gl.createShader(type)
  if (!shader) return null
  gl.shaderSource(shader, source)
  gl.compileShader(shader)
  if (gl.getShaderParameter(shader, gl.COMPILE_STATUS)) return shader
  gl.deleteShader(shader)
  return null
}

function createProgram(gl: WebGL2RenderingContext) {
  const vertex = compileShader(gl, gl.VERTEX_SHADER, VERTEX_SHADER)
  const fragment = compileShader(gl, gl.FRAGMENT_SHADER, FRAGMENT_SHADER)
  const program = gl.createProgram()
  if (vertex && fragment && program) {
    gl.attachShader(program, vertex)
    gl.attachShader(program, fragment)
    gl.linkProgram(program)
  }
  gl.deleteShader(vertex)
  gl.deleteShader(fragment)
  if (program && gl.getProgramParameter(program, gl.LINK_STATUS)) return program
  gl.deleteProgram(program)
  return null
}

function flatVertices() {
  const positions = [-180, 0, 1, 180, 0, 1, 0, FLAT_SOUTH, 0, 0, FLAT_NORTH, 0]
  const primaryCount = positions.length / 3
  for (const lat of LAT_LINES) {
    if (lat !== 0) positions.push(-180, lat, 1, 180, lat, 1)
  }
  for (const lng of LNG_LINES) {
    if (lng !== 0) positions.push(lng, FLAT_SOUTH, 0, lng, FLAT_NORTH, 0)
  }
  const gridCount = positions.length / 3
  for (const [lng, lat] of flatLandDots()) {
    if (lat >= FLAT_SOUTH) positions.push(lng, lat, 0)
  }
  return { positions: new Float32Array(positions), primaryCount, gridCount }
}

function globeVertices() {
  const dots = landDots()
  const positions = new Float32Array(dots.length * 3)
  dots.forEach(([lng, lat], index) => {
    const cosLat = Math.cos(lat * D2R)
    positions[index * 3] = cosLat * Math.cos(lng * D2R)
    positions[index * 3 + 1] = cosLat * Math.sin(lng * D2R)
    positions[index * 3 + 2] = Math.sin(lat * D2R)
  })
  return { positions, primaryCount: 0, gridCount: 0 }
}

let flatGeometry: ReturnType<typeof flatVertices> | undefined
let globeGeometry: ReturnType<typeof globeVertices> | undefined

/** Uploads land dots and graticule geometry once; camera changes only update projection uniforms. */
export function createRouteLandRenderer(canvas: HTMLCanvasElement, view: LandProjection['view']) {
  const gl = canvas.getContext('webgl2')
  if (!gl) return null
  const program = createProgram(gl)
  const buffer = gl.createBuffer()
  const vao = gl.createVertexArray()
  const dispose = () => {
    gl.deleteVertexArray(vao)
    gl.deleteBuffer(buffer)
    gl.deleteProgram(program)
  }
  if (!program || !buffer || !vao) {
    dispose()
    return null
  }

  const { positions, primaryCount, gridCount } = view === 'flat'
    ? (flatGeometry ??= flatVertices())
    : (globeGeometry ??= globeVertices())
  gl.bindVertexArray(vao)
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer)
  gl.bufferData(gl.ARRAY_BUFFER, positions, gl.STATIC_DRAW)
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 0, 0)
  gl.enableVertexAttribArray(0)
  gl.useProgram(program)
  gl.enable(gl.BLEND)
  gl.blendFuncSeparate(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA, gl.ONE, gl.ONE_MINUS_SRC_ALPHA)

  const size = gl.getUniformLocation(program, 'u_size')
  const projection = gl.getUniformLocation(program, 'u_view')
  const radius = gl.getUniformLocation(program, 'u_radius')
  const pointSize = gl.getUniformLocation(program, 'u_pointSize')
  const round = gl.getUniformLocation(program, 'u_round')
  const color = gl.getUniformLocation(program, 'u_color')

  const draw = (width: number, height: number, ratio: number, camera: LandProjection, palette: LandPalette) => {
    if (!width || !height) return
    gl.viewport(0, 0, canvas.width, canvas.height)
    gl.uniform2f(size, width, height)
    const [r, g, b] = palette.dotRgb
    const setColor = (alpha: number) => gl.uniform4f(color, r / 255, g / 255, b / 255, alpha)

    if (camera.view === 'flat') {
      const fillAlpha = palette.isDark ? 0.24 : 0.35
      const [bgR, bgG, bgB] = palette.mutedRgb
      gl.clearColor(bgR * fillAlpha / 255, bgG * fillAlpha / 255, bgB * fillAlpha / 255, fillAlpha)
      gl.clear(gl.COLOR_BUFFER_BIT)
      gl.uniform4f(projection, camera.center, camera.offsetY, camera.scale, 0)
      gl.uniform1f(radius, -1)
      gl.uniform1i(round, 0)
      gl.uniform1f(pointSize, 1)
      setColor(palette.isDark ? 0.13 : 0.15)
      gl.drawArrays(gl.LINES, 0, primaryCount)
      setColor(palette.isDark ? 0.065 : 0.085)
      gl.drawArrays(gl.LINES, primaryCount, gridCount - primaryCount)
      gl.uniform1i(round, 1)
      gl.uniform1f(pointSize, Math.max(0.55, Math.min(1.12, camera.scale * 1.5 * 0.30)) * 2 * ratio)
      setColor(palette.isDark ? 0.56 : 0.60)
    } else {
      const longitude = camera.rotation[0] * D2R
      const latitude = -camera.rotation[1] * D2R
      gl.clearColor(0, 0, 0, 0)
      gl.clear(gl.COLOR_BUFFER_BIT)
      gl.uniform4f(projection, Math.sin(longitude), Math.cos(longitude), Math.sin(latitude), Math.cos(latitude))
      gl.uniform1f(radius, camera.radius)
      gl.uniform1i(round, 0)
      gl.uniform1f(pointSize, Math.max(0.6, Math.min(1.5, camera.radius * 1.5 * D2R * 0.5)) * ratio)
      setColor(1)
    }
    gl.drawArrays(gl.POINTS, gridCount, positions.length / 3 - gridCount)
  }

  return { draw, dispose }
}

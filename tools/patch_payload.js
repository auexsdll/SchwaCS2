/* patch_payload.js — rebrand + re-art the CS2 client payload.
 *
 * Usage: node patch_payload.js <in.dll> <out.dll> <intro.png>
 *
 * 1. Renames every Zeynx / ZEYNX / zeynx token to Schwa / SCHWA / schwa. All
 *    three spellings are exactly the same byte length, so the patch is a safe
 *    in-place overwrite of the ASCII and the UTF-16LE pools: paths, sounds,
 *    log names, the registry key, the Discord RPC, the scoreboard tag and the
 *    asset lookups all stay consistent with each other.
 * 2. Rewrites the two community links to schwapriv.cc (shorter, zero padded).
 * 3. Replaces the loading-screen artwork (RT_RCDATA 207) with the new PNG and
 *    updates the resource data entry when the new image is smaller.
 */
const fs = require('fs')

const [, , inPath, outPath, pngPath, blankPath] = process.argv
if (!inPath || !outPath || !pngPath) {
  console.error('usage: node patch_payload.js <in.dll> <out.dll> <intro.png> <blank.png>')
  process.exit(2)
}

let buf = fs.readFileSync(inPath)
const report = []

function count(hay, needle) {
  let n = 0
  let i = 0
  for (;;) {
    i = hay.indexOf(needle, i)
    if (i < 0) return n
    n++
    i += needle.length
  }
}

/* same-length replace, ASCII */
function replAsciiSame(from, to) {
  const a = Buffer.from(from, 'ascii')
  const b = Buffer.from(to, 'ascii')
  if (a.length !== b.length) throw new Error(`ascii length mismatch ${from}`)
  const n = count(buf, a)
  let i = 0
  let done = 0
  for (;;) {
    i = buf.indexOf(a, i)
    if (i < 0) break
    b.copy(buf, i)
    i += b.length
    done++
  }
  if (done !== n) throw new Error('count mismatch')
  return done
}

/* same-length replace, UTF-16LE */
function replWideSame(from, to) {
  const a = Buffer.from(from, 'utf16le')
  const b = Buffer.from(to, 'utf16le')
  if (a.length !== b.length) throw new Error(`wide length mismatch ${from}`)
  let i = 0
  let done = 0
  for (;;) {
    i = buf.indexOf(a, i)
    if (i < 0) break
    b.copy(buf, i)
    i += b.length
    done++
  }
  return done
}

/* shorter replace + zero padding, ASCII only (wide strings are asset paths and
 * must keep pointing at the stored entries) */
function replAsciiShorter(from, to) {
  const a = Buffer.from(from, 'ascii')
  const b = Buffer.from(to, 'ascii')
  if (b.length > a.length) throw new Error(`replacement too long: ${to}`)
  let i = 0
  let done = 0
  for (;;) {
    i = buf.indexOf(a, i)
    if (i < 0) break
    b.copy(buf, i)
    buf.fill(0, i + b.length, i + a.length)
    i += a.length
    done++
  }
  return `ascii:${done}`
}
/* shorter replace + zero padding, ASCII and wide */
function replShorter(from, to) {
  const out = []
  for (const enc of ['ascii', 'utf16le']) {
    const a = Buffer.from(from, enc)
    const b = Buffer.from(to, enc)
    if (b.length > a.length) throw new Error(`replacement too long: ${to}`)
    let i = 0
    let done = 0
    for (;;) {
      i = buf.indexOf(a, i)
      if (i < 0) break
      b.copy(buf, i)
      buf.fill(0, i + b.length, i + a.length)
      i += a.length
      done++
    }
    out.push(`${enc}:${done}`)
  }
  return out.join(' ')
}

/* Empty a whole null-terminated token (the drawing code then renders nothing).
 * Only exact tokens are touched: the pool stores unrelated code strings next to
 * the UI labels, so a substring hit has to be ignored. */
function blankToken(text) {
  const a = Buffer.from(text, 'ascii')
  let i = 0
  let done = 0
  for (;;) {
    i = buf.indexOf(a, i)
    if (i < 0) break
    const atStart = i === 0 || buf[i - 1] === 0
    const atEnd = i + a.length < buf.length && buf[i + a.length] === 0
    if (atStart && atEnd) {
      buf.fill(0, i, i + a.length)
      done++
      i += a.length
    } else {
      i += 1
    }
  }
  return done
}

/* Replace a whole token found at a known offset. Used for the two loading
 * screen hints, whose Turkish spelling carries a byte that is not plain ASCII
 * (the pool is cp1254), so matching by text would be fragile. */
function replaceTokenAt(offset, text) {
  let end = offset
  while (end < buf.length && buf[end] !== 0) end++
  const len = end - offset
  const a = Buffer.from(text, 'ascii')
  if (a.length > len) throw new Error(`token at 0x${offset.toString(16)} holds ${len} bytes, "${text}" needs ${a.length}`)
  a.copy(buf, offset)
  buf.fill(0, offset + a.length, end)
  return len
}

/* ---------------------------------------------------------------- strings -- */
report.push(`Zeynx  -> Schwa  ascii=${replAsciiSame('Zeynx', 'Schwa')} wide=${replWideSame('Zeynx', 'Schwa')}`)
report.push(`ZEYNX  -> SCHWA  ascii=${replAsciiSame('ZEYNX', 'SCHWA')} wide=${replWideSame('ZEYNX', 'SCHWA')}`)
report.push(`zeynx  -> schwa  ascii=${replAsciiSame('zeynx', 'schwa')} wide=${replWideSame('zeynx', 'schwa')}`)

/* the loading screen draws the title and the community box itself, and the new
 * artwork already carries both, so those strings are emptied (no double text) */
report.push(`blank title      ${blankToken('SCHWA CLIENT')}`)
report.push(`blank community  ${blankToken('SCHWA COMMUNITY')}`)
report.push(`blank link 1     ${blankToken('https://discord.gg/cscheat')}`)
report.push(`blank link 2     ${blankToken('discord.gg/freecheat')}`)

/* RPC text + the remaining link keep the new brand */
report.push(`discord.gg/cscheat -> schwapriv.cc  ${replShorter('discord.gg/cscheat', 'schwapriv.cc')}`)

/* the credits: only the owner stays, everyone else is emptied out. The fourth
 * card's role is a pointer into "Community Manager" + 10, so it goes with it. */
report.push(`owner name       ${replAsciiShorter('vdmrdm', 'schwa')}`)
report.push(`blank Swix       ${blankToken('Swix')}`)
report.push(`blank Pandam     ${blankToken('Pandam')}`)
report.push(`blank bananamiye ${blankToken('bananamiye')}`)
report.push(`blank Developer  ${blankToken('Developer')}`)
report.push(`blank CommMgr    ${blankToken('Community Manager')}`)

/* product naming: the client names itself SchwaPriv everywhere it is shown */
report.push(`Schwa Client -> SchwaPriv  ${replAsciiShorter('Schwa Client', 'SchwaPriv')}`)
report.push(`overlay hint EN  ${replaceTokenAt(0x46958A, 'No custom models - schwapriv.cc')} chars`)
report.push(`overlay hint TR  ${replaceTokenAt(0x45D60D, 'Custom model paketi yok - schwapriv.cc')} chars`)

/* ------------------------------------------------------------- resources -- */
/* minimal PE resource walk: find (RT_RCDATA=10, id) data entry */
function findResourceDataEntry(image, type, id) {
  const peOff = image.readUInt32LE(0x3c)
  const optSize = image.readUInt16LE(peOff + 20)
  const numSections = image.readUInt16LE(peOff + 6)
  const sections = []
  const secBase = peOff + 24 + optSize
  for (let i = 0; i < numSections; i++) {
    const s = secBase + i * 40
    sections.push({
      name: image.toString('ascii', s, s + 8).replace(/\0+$/, ''),
      va: image.readUInt32LE(s + 12),
      size: image.readUInt32LE(s + 16),
      ptr: image.readUInt32LE(s + 20),
    })
  }
  const rvaToOff = (rva) => {
    for (const s of sections) {
      if (rva >= s.va && rva < s.va + Math.max(s.size, 1)) return s.ptr + (rva - s.va)
    }
    return -1
  }
  const resDirRva = image.readUInt32LE(peOff + 24 + 112 + 2 * 8) // index 2 = resources
  const resOff = rvaToOff(resDirRva)
  if (resOff < 0) throw new Error('no resource directory')

  const walk = (dirOff, path) => {
    const named = image.readUInt16LE(dirOff + 12)
    const ids = image.readUInt16LE(dirOff + 14)
    for (let i = 0; i < named + ids; i++) {
      const e = dirOff + 16 + i * 8
      const name = image.readUInt32LE(e)
      const target = image.readUInt32LE(e + 4)
      const isDir = (target & 0x80000000) !== 0
      const off = target & 0x7fffffff
      if (name !== path[0]) continue
      if (!isDir) continue
      if (path.length === 1) {
        const d = resOff + off
        const entries = image.readUInt16LE(d + 12) + image.readUInt16LE(d + 14)
        if (!entries) return null
        const de = resOff + (image.readUInt32LE(d + 16 + 4) & 0x7fffffff)
        return { entry: de, rva: image.readUInt32LE(de), size: image.readUInt32LE(de + 4) }
      }
      const r = walk(resOff + off, path.slice(1))
      if (r) return r
    }
    return null
  }
  return walk(resOff, [type, id])
}

/* write `data` into an RCDATA slot, keeping the resource directory in sync */
function patchResource(image, id, data, label) {
  const found = findResourceDataEntry(image, 10, id)
  if (!found) throw new Error(`resource ${id} not found`)
  const peOff = image.readUInt32LE(0x3c)
  const optSize = image.readUInt16LE(peOff + 20)
  const numSections = image.readUInt16LE(peOff + 6)
  const secBase = peOff + 24 + optSize
  let off = -1
  for (let i = 0; i < numSections; i++) {
    const s = secBase + i * 40
    const va = image.readUInt32LE(s + 12)
    const size = image.readUInt32LE(s + 16)
    const ptr = image.readUInt32LE(s + 20)
    if (found.rva >= va && found.rva < va + size) { off = ptr + (found.rva - va); break }
  }
  if (off < 0) throw new Error(`resource ${id} data outside sections`)
  if (data.length > found.size) {
    throw new Error(`${label}: ${data.length} bytes do not fit the ${found.size} byte slot`)
  }
  data.copy(image, off)
  image.fill(0, off + data.length, off + found.size)
  image.writeUInt32LE(data.length, found.entry + 4)
  return `${found.size} -> ${data.length} bytes`
}

const png = fs.readFileSync(pngPath)
report.push(`resource 207 (loading screen) ${patchResource(buf, 207, png, 'loading screen')}`)

/* the vendor logo splash (shield + wordmark) and the three staff avatars are
 * emptied; the first card keeps its portrait */
const blankPng = fs.readFileSync(blankPath)
report.push(`resource 203 (logo splash) ${patchResource(buf, 203, blankPng, 'logo splash')}`)
for (const id of [253, 255, 257]) {
  report.push(`resource ${id} (avatar) ${patchResource(buf, id, blankPng, `avatar ${id}`)}`)
}

fs.writeFileSync(outPath, buf)
console.log(report.join('\n'))
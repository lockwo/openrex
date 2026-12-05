// Usage: node tools/import-palettes.mjs /path/to/SuperDesignTokens/.../themes.json
// Retain color values only. The upstream file also includes assets for a
// different renderer and several redundant representations of each color.
import { readFile, writeFile } from 'node:fs/promises';

const linear = x => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
const srgb = x => x <= 0.0031308 ? x * 12.92 : 1.055 * x ** (1 / 2.4) - 0.055;
const byte = x => Math.round(Math.max(0, Math.min(1, x)) * 255).toString(16).padStart(2, '0');
function p3Hex({red,green,blue,colorSpace,alpha}) {
  if (colorSpace !== 'display-p3' || alpha !== 1) throw Error('Expected opaque Display P3 color');
  const [r,g,b] = [red,green,blue].map(linear);
  // Linear Display P3 to linear sRGB, both D65. Clip only after the transform.
  return '#' + [1.22494018*r - 0.22494018*g, -0.04205695*r + 1.04205695*g,
    -0.01963755*r - 0.07863605*g + 1.09827360*b].map(x => byte(srgb(x))).join('');
}
function extract({id,name,appearance,source,palette,cssVariables:v}) {
  if (source.ansi.length !== 16 || palette.length !== 256) throw Error(`Invalid palette: ${id}`);
  const ui = {};
  for (const [key,token] of Object.entries({rail:'sidebar',bar:'pane',ink:'text',muted:'text-secondary',line:'border',hover:'hover',active:'selected',accent:'accent',button:'accent-on-solid'})) {
    const value = v['--super-' + token];
    if (typeof value !== 'string') throw Error(`Missing ${token} for ${id}`);
    ui[key] = value.startsWith('rgb(') ? value : `rgb(${value})`;
  }
  const {background,foreground,cursor,cursorText:cursorAccent,selectionBackground,selectionForeground,ansi} = source;
  return {id,name,appearance,ui,terminal:{background,foreground,cursor,cursorAccent,selectionBackground,selectionForeground},ansi,
    extendedAnsi:palette.slice(16).map(p3Hex)};
}
if (!process.argv[2]) throw Error('Pass the path to the reference themes.json');
const records = JSON.parse(await readFile(process.argv[2], 'utf8')).map(extract);
if (new Set(records.map(t => t.id)).size !== records.length) throw Error('Duplicate theme ID');
// One record per line makes palette updates independent in source control.
await writeFile(new URL('../src/palettes.json', import.meta.url), '[\n' + records.map(t => '  ' + JSON.stringify(t)).join(',\n') + '\n]\n');

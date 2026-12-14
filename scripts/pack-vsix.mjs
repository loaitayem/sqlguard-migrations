#!/usr/bin/env node
// Zero-dependency deterministic .vsix packager (fs, path, zlib only). Check the result with `unzip -t`.

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, i) => {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** Little-endian record writer: fields are [offset, value, byteWidth = 4]; unwritten bytes stay zero. */
const rec = (len, fields) => {
  const b = Buffer.alloc(len);
  for (const [o, v, w = 4] of fields) b[`writeUInt${w * 8}LE`](v >>> 0, o);
  return b;
};

function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  const dosDate = ((2026 - 1980) << 9) | (12 << 5) | 13; // fixed date: deterministic output, time 0

  for (const entry of entries) {
    const name = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8');
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const packed = zlib.deflateRawSync(data, { level: 9 });
    const crc = crc32(data);
    // 0x0800 = UTF-8 names, method 8 = DEFLATE, version needed 2.0
    const common = [[16, crc], [20, packed.length], [24, data.length], [28, name.length, 2]];
    localParts.push(rec(30, [[0, 0x04034b50], [4, 20, 2], [6, 0x0800, 2], [8, 8, 2], [12, dosDate, 2], [14, crc], [18, packed.length], [22, data.length], [26, name.length, 2]]), name, packed);
    centralParts.push(rec(46, [[0, 0x02014b50], [4, (3 << 8) | 20, 2], [6, 20, 2], [8, 0x0800, 2], [10, 8, 2], [14, dosDate, 2], ...common, [38, 0o100644 << 16], [42, offset]]), name);
    offset += 30 + name.length + packed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = rec(22, [[0, 0x06054b50], [8, entries.length, 2], [10, entries.length, 2], [12, centralDir.length], [16, offset]]);
  return Buffer.concat([...localParts, centralDir, eocd]);
}

function xmlEscape(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildContentTypesXml() {
  return `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".vsixmanifest" ContentType="text/xml"/>
  <Default Extension=".json" ContentType="application/json"/>
  <Default Extension=".js" ContentType="application/javascript"/>
  <Default Extension=".md" ContentType="text/markdown"/>
  <Default Extension=".png" ContentType="image/png"/>
  <Default Extension=".txt" ContentType="text/plain"/>
</Types>
`;
}

function buildVsixManifestXml(pkg) {
  const categories = (pkg.categories || []).join(',');
  const tags = (pkg.keywords || []).join(',');
  const bannerColor = (pkg.galleryBanner && pkg.galleryBanner.color) || '#1E1E2E';
  const bannerTheme = (pkg.galleryBanner && pkg.galleryBanner.theme) || 'dark';
  const url = (v) => (v && typeof v === 'object' ? v.url : v) || '';
  const repoUrl = url(pkg.repository);
  const bugsUrl = url(pkg.bugs);

  const extraProps = [];
  if (repoUrl) {
    extraProps.push(`      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${xmlEscape(repoUrl)}" />`);
    extraProps.push(`      <Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="${xmlEscape(repoUrl)}" />`);
  }
  if (bugsUrl) {
    extraProps.push(`      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="${xmlEscape(bugsUrl)}" />`);
  }

  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${xmlEscape(pkg.name)}" Version="${xmlEscape(pkg.version)}" Publisher="${xmlEscape(pkg.publisher)}" />
    <DisplayName>${xmlEscape(pkg.displayName)}</DisplayName>
    <Description xml:space="preserve">${xmlEscape(pkg.description)}</Description>
    <Tags>${xmlEscape(tags)}</Tags>
    <Categories>${xmlEscape(categories)}</Categories>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="${xmlEscape(pkg.engines.vscode)}" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value="" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="${xmlEscape(bannerColor)}" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="${xmlEscape(bannerTheme)}" />
${extraProps.join('\n')}
    </Properties>
    <License>extension/LICENSE.txt</License>
    <Icon>extension/${xmlEscape(pkg.icon)}</Icon>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" d:Source="File" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" d:Source="File" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true" d:Source="File" />
    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/${xmlEscape(pkg.icon)}" Addressable="true" d:Source="File" />
  </Assets>
</PackageManifest>
`;
}

function assertOpcCoverage(contentTypesXml, zipEntries) {
  const defaultExts = new Set(
    [...contentTypesXml.matchAll(/Extension="([^"]*)"/g)].map((m) => m[1].toLowerCase())
  );
  const overrides = new Set([...contentTypesXml.matchAll(/PartName="([^"]*)"/g)].map((m) => m[1]));

  const uncovered = zipEntries
    .filter((e) => e.name !== '[Content_Types].xml')
    .filter((e) => {
      const ext = path.extname(e.name).toLowerCase();
      return !(ext && (defaultExts.has(ext) || defaultExts.has(ext.slice(1)))) && !overrides.has(`/${e.name}`);
    })
    .map((e) => e.name);
  if (uncovered.length) throw new Error(`OPC coverage check failed — unmapped parts: ${uncovered.join(', ')}`);
}

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

const coreDir = path.join(ROOT, 'src', 'core');
const coreFiles = fs.readdirSync(coreDir).filter((f) => f.endsWith('.js')).sort();
if (coreFiles.length === 0) throw new Error('No src/core/*.js files found');
const shippedFiles = [
  { src: 'package.json', dest: 'extension/package.json' },
  { src: 'README.md', dest: 'extension/README.md' },
  { src: 'LICENSE', dest: 'extension/LICENSE.txt' },
  { src: 'icon.png', dest: 'extension/icon.png' },
  { src: 'src/extension.js', dest: 'extension/src/extension.js' },
  ...coreFiles.map((f) => ({ src: `src/core/${f}`, dest: `extension/src/core/${f}` })),
];

const contentTypesXml = buildContentTypesXml();
const zipEntries = [
  { name: '[Content_Types].xml', data: contentTypesXml },
  { name: 'extension.vsixmanifest', data: buildVsixManifestXml(pkg) },
];

for (const fileSpec of shippedFiles) {
  const abs = path.join(ROOT, fileSpec.src);
  if (!fs.existsSync(abs)) {
    throw new Error(`Missing required shipped file: ${fileSpec.src}`);
  }
  zipEntries.push({
    name: fileSpec.dest,
    data: fs.readFileSync(abs),
  });
}

assertOpcCoverage(contentTypesXml, zipEntries);

const distDir = path.join(ROOT, 'dist');
fs.mkdirSync(distDir, { recursive: true });
const outFile = path.join(distDir, `${pkg.name}-${pkg.version}.vsix`);
const zipBuffer = buildZip(zipEntries);
fs.writeFileSync(outFile, zipBuffer);

console.log(`Built VSIX: ${outFile} (${zipBuffer.length} bytes, ${zipEntries.length} entries)`);

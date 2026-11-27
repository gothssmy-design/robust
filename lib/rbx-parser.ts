import { XMLParser } from 'fast-xml-parser';
import { decompress as decompressZstd } from 'fzstd';
import type { ExtractedScript, HierarchyNode, ScriptClassName } from '../src/types/scanner';

const RBX_BINARY_MAGIC = Buffer.from([
  0x3c, 0x72, 0x6f, 0x62, 0x6c, 0x6f, 0x78, 0x21,
  0x89, 0xff, 0x0d, 0x0a, 0x1a, 0x0a,
]);

const SCRIPT_CLASSES = new Set<ScriptClassName>([
  'Script',
  'LocalScript',
  'ModuleScript',
  'CoreScript',
]);

export interface ParsedRobloxModel {
  format: 'binary' | 'xml';
  totalInstances: number;
  scripts: ExtractedScript[];
  hierarchy: HierarchyNode[];
}

/**
 * Decompresses a Roblox raw LZ4 block safely with bounds checking.
 */
export function decompressLz4Block(src: Uint8Array, expectedSize: number): Uint8Array {
  const dst = new Uint8Array(expectedSize);
  let sIdx = 0;
  let dIdx = 0;

  while (sIdx < src.length) {
    const token = src[sIdx++];
    let literalLength = (token >> 4) & 0x0f;

    if (literalLength === 15) {
      let extra = 255;
      while (extra === 255 && sIdx < src.length) {
        extra = src[sIdx++];
        literalLength += extra;
      }
    }

    if (literalLength > 0) {
      if (sIdx + literalLength > src.length || dIdx + literalLength > dst.length) {
        throw new Error('Corrupt LZ4 block: literal out of bounds');
      }
      dst.set(src.subarray(sIdx, sIdx + literalLength), dIdx);
      sIdx += literalLength;
      dIdx += literalLength;
    }

    if (sIdx >= src.length) {
      break;
    }

    if (sIdx + 2 > src.length) {
      throw new Error('Corrupt LZ4 block: missing offset');
    }
    const offset = src[sIdx] | (src[sIdx + 1] << 8);
    sIdx += 2;
    if (offset === 0 || offset > dIdx) {
      throw new Error('Corrupt LZ4 block: invalid match offset');
    }

    let matchLength = (token & 0x0f) + 4;
    if ((token & 0x0f) === 15) {
      let extra = 255;
      while (extra === 255 && sIdx < src.length) {
        extra = src[sIdx++];
        matchLength += extra;
      }
    }

    if (dIdx + matchLength > dst.length) {
      throw new Error('Corrupt LZ4 block: match exceeds output buffer');
    }

    // Copy byte-by-byte to handle overlapping RLE matches accurately
    for (let i = 0; i < matchLength; i++) {
      dst[dIdx] = dst[dIdx - offset];
      dIdx++;
    }
  }

  return dst;
}

function isZstdCompressed(buf: Uint8Array): boolean {
  return buf.length >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd;
}

/**
 * Un-interleaves Roblox binary int32 array and decodes zigzag + optional cumulative delta.
 */
function readInterleavedInt32(
  data: Uint8Array,
  offset: number,
  count: number,
  cumulativeDelta = false
): { values: number[]; nextOffset: number } {
  const byteLen = count * 4;
  if (offset + byteLen > data.length) {
    throw new Error('Unexpected end of Roblox binary chunk while reading interleaved int32');
  }

  const values: number[] = new Array(count);
  let accumulator = 0;

  for (let i = 0; i < count; i++) {
    const b0 = data[offset + i];
    const b1 = data[offset + count + i];
    const b2 = data[offset + count * 2 + i];
    const b3 = data[offset + count * 3 + i];
    const encoded = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    // Roblox zigzag decode: (n >>> 1) ^ -(n & 1)
    const signed = (encoded >>> 1) ^ -(encoded & 1);
    if (cumulativeDelta) {
      accumulator += signed;
      values[i] = accumulator;
    } else {
      values[i] = signed;
    }
  }

  return { values, nextOffset: offset + byteLen };
}

function readRbxString(data: Uint8Array, offset: number): { value: string; nextOffset: number } {
  if (offset + 4 > data.length) {
    throw new Error('Unexpected end of Roblox binary chunk while reading string length');
  }
  const len =
    (data[offset] |
      (data[offset + 1] << 8) |
      (data[offset + 2] << 16) |
      (data[offset + 3] << 24)) >>>
    0;
  const start = offset + 4;
  if (start + len > data.length) {
    throw new Error('Unexpected end of Roblox binary chunk while reading string bytes');
  }
  const value = Buffer.from(data.subarray(start, start + len)).toString('utf8');
  return { value, nextOffset: start + len };
}

interface BinaryInstance {
  referent: number;
  className: string;
  name: string;
  source: string;
  disabled: boolean;
  parentReferent: number;
  children: number[];
}

function parseBinaryRobloxBuffer(buffer: Buffer): ParsedRobloxModel {
  if (buffer.length < 32) {
    throw new Error('File is too small to be a valid Roblox binary file.');
  }

  const version = buffer.readUInt16LE(14);
  if (version > 2) {
    throw new Error(`Unsupported Roblox binary version: ${version}`);
  }

  // Bytes 16..19 classCount, 20..23 instanceCount, 24..31 reserved
  let pos = 32;
  const instances = new Map<number, BinaryInstance>();
  const classInstances = new Map<number, { className: string; referents: number[] }>();

  while (pos + 16 <= buffer.length) {
    const chunkType = buffer.subarray(pos, pos + 4).toString('ascii');
    const compressedLen = buffer.readUInt32LE(pos + 4);
    const uncompressedLen = buffer.readUInt32LE(pos + 8);
    pos += 16;

    const payloadLen = compressedLen > 0 ? compressedLen : uncompressedLen;
    if (pos + payloadLen > buffer.length) {
      throw new Error(`Truncated ${chunkType} chunk in Roblox binary file.`);
    }

    const rawChunk = buffer.subarray(pos, pos + payloadLen);
    pos += payloadLen;

    if (chunkType === 'END\0') {
      break;
    }

    let chunkData: Uint8Array;
    if (compressedLen > 0) {
      if (isZstdCompressed(rawChunk)) {
        chunkData = decompressZstd(rawChunk);
      } else {
        chunkData = decompressLz4Block(rawChunk, uncompressedLen);
      }
    } else {
      chunkData = rawChunk;
    }

    if (chunkType === 'INST') {
      let cPos = 0;
      const classIndex =
        (chunkData[cPos] |
          (chunkData[cPos + 1] << 8) |
          (chunkData[cPos + 2] << 16) |
          (chunkData[cPos + 3] << 24)) >>>
        0;
      cPos += 4;
      const { value: className, nextOffset } = readRbxString(chunkData, cPos);
      cPos = nextOffset;
      const objectFormat = chunkData[cPos++];
      const instCount =
        (chunkData[cPos] |
          (chunkData[cPos + 1] << 8) |
          (chunkData[cPos + 2] << 16) |
          (chunkData[cPos + 3] << 24)) >>>
        0;
      cPos += 4;

      const { values: referents } = readInterleavedInt32(chunkData, cPos, instCount, true);
      // Skip service markers if objectFormat === 1 (they follow referents)
      void objectFormat;

      classInstances.set(classIndex, { className, referents });
      for (const ref of referents) {
        instances.set(ref, {
          referent: ref,
          className,
          name: className,
          source: '',
          disabled: false,
          parentReferent: -1,
          children: [],
        });
      }
    } else if (chunkType === 'PROP') {
      let cPos = 0;
      const classIndex =
        (chunkData[cPos] |
          (chunkData[cPos + 1] << 8) |
          (chunkData[cPos + 2] << 16) |
          (chunkData[cPos + 3] << 24)) >>>
        0;
      cPos += 4;
      const { value: propName, nextOffset } = readRbxString(chunkData, cPos);
      cPos = nextOffset;
      const propType = chunkData[cPos++];

      const cls = classInstances.get(classIndex);
      if (!cls) continue;

      if (propType === 0x01 && (propName === 'Name' || propName === 'Source')) {
        for (const ref of cls.referents) {
          const { value, nextOffset: next } = readRbxString(chunkData, cPos);
          cPos = next;
          const inst = instances.get(ref);
          if (inst) {
            if (propName === 'Name') inst.name = value;
            if (propName === 'Source') inst.source = value;
          }
        }
      } else if (propType === 0x02 && propName === 'Disabled') {
        for (const ref of cls.referents) {
          const val = chunkData[cPos++] !== 0;
          const inst = instances.get(ref);
          if (inst) inst.disabled = val;
        }
      }
    } else if (chunkType === 'PRNT') {
      let cPos = 0;
      const prntVersion = chunkData[cPos++];
      void prntVersion;
      const count =
        (chunkData[cPos] |
          (chunkData[cPos + 1] << 8) |
          (chunkData[cPos + 2] << 16) |
          (chunkData[cPos + 3] << 24)) >>>
        0;
      cPos += 4;
      const childrenRes = readInterleavedInt32(chunkData, cPos, count, true);
      const parentsRes = readInterleavedInt32(chunkData, childrenRes.nextOffset, count, true);

      for (let i = 0; i < count; i++) {
        const childRef = childrenRes.values[i];
        const parentRef = parentsRes.values[i];
        const child = instances.get(childRef);
        if (child) {
          child.parentReferent = parentRef;
        }
        const parent = instances.get(parentRef);
        if (parent) {
          parent.children.push(childRef);
        }
      }
    }
  }

  const roots: BinaryInstance[] = [];
  for (const inst of instances.values()) {
    if (inst.parentReferent === -1 || !instances.has(inst.parentReferent)) {
      roots.push(inst);
    }
  }

  const scripts: ExtractedScript[] = [];

  function buildNode(inst: BinaryInstance, parentPath: string, parentName: string, parentClass: string): HierarchyNode {
    const safeDisplayName = inst.name.length > 0 ? inst.name : '(Unnamed)';
    const currentPath = parentPath ? `${parentPath}.${safeDisplayName}` : safeDisplayName;
    const isScript = SCRIPT_CLASSES.has(inst.className as ScriptClassName);
    const scriptId = isScript ? `script_${inst.referent}_${scripts.length}` : undefined;

    if (isScript) {
      const source = inst.source ?? '';
      scripts.push({
        id: scriptId!,
        name: inst.name,
        className: inst.className as ScriptClassName,
        path: currentPath,
        parentName,
        parentClass,
        source,
        disabled: inst.disabled,
        lineCount: source.length === 0 ? 0 : source.split(/\r?\n/).length,
        charCount: source.length,
      });
    }

    const childNodes: HierarchyNode[] = [];
    for (const childRef of inst.children) {
      const childInst = instances.get(childRef);
      if (childInst) {
        childNodes.push(buildNode(childInst, currentPath, inst.name, inst.className));
      }
    }

    return {
      id: `node_${inst.referent}`,
      name: inst.name,
      className: inst.className,
      path: currentPath,
      isScript,
      scriptId,
      flaggedCount: 0,
      children: childNodes,
    };
  }

  const hierarchy = roots.map((r) => buildNode(r, '', 'DataModel', 'DataModel'));

  return {
    format: 'binary',
    totalInstances: instances.size,
    scripts,
    hierarchy,
  };
}

interface OrderedXmlNode {
  [key: string]: unknown;
  ':@'?: Record<string, string>;
}

function extractTextContent(children: unknown): string {
  if (!Array.isArray(children)) return '';
  let out = '';
  for (const entry of children) {
    if (entry && typeof entry === 'object' && '#text' in entry) {
      out += String((entry as Record<string, unknown>)['#text'] ?? '');
    }
  }
  return out;
}

function parseXmlRobloxBuffer(xmlString: string): ParsedRobloxModel {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    preserveOrder: true,
    trimValues: false,
    parseTagValue: false,
  });

  const parsed = parser.parse(xmlString) as OrderedXmlNode[];
  const robloxRoot = parsed.find((node) => 'roblox' in node);
  if (!robloxRoot || !Array.isArray(robloxRoot['roblox'])) {
    throw new Error('Invalid Roblox XML file: missing <roblox> root element.');
  }

  const rootChildren = robloxRoot['roblox'] as OrderedXmlNode[];
  const scripts: ExtractedScript[] = [];
  let totalInstances = 0;
  let nodeSeq = 0;

  function visitItem(
    itemWrapper: OrderedXmlNode,
    parentPath: string,
    parentName: string,
    parentClass: string
  ): HierarchyNode {
    totalInstances++;
    const currentId = `xml_${++nodeSeq}`;
    const attrs = itemWrapper[':@'] ?? {};
    const className = attrs['@_class'] || 'Instance';
    const itemChildren = Array.isArray(itemWrapper['Item'])
      ? (itemWrapper['Item'] as OrderedXmlNode[])
      : [];

    let name = className;
    let source = '';
    let disabled = false;

    const childItemWrappers: OrderedXmlNode[] = [];

    for (const child of itemChildren) {
      if ('Properties' in child && Array.isArray(child['Properties'])) {
        const props = child['Properties'] as OrderedXmlNode[];
        for (const prop of props) {
          const propAttrs = prop[':@'] ?? {};
          const propName = propAttrs['@_name'];
          if ('string' in prop && propName === 'Name') {
            name = extractTextContent(prop['string']);
          } else if ('ProtectedString' in prop && propName === 'Source') {
            source = extractTextContent(prop['ProtectedString']);
          } else if ('string' in prop && propName === 'Source') {
            source = extractTextContent(prop['string']);
          } else if ('bool' in prop && propName === 'Disabled') {
            disabled = extractTextContent(prop['bool']).trim().toLowerCase() === 'true';
          }
        }
      } else if ('Item' in child) {
        childItemWrappers.push(child);
      }
    }

    const displayName = name.length > 0 ? name : '(Unnamed)';
    const currentPath = parentPath ? `${parentPath}.${displayName}` : displayName;
    const isScript = SCRIPT_CLASSES.has(className as ScriptClassName);
    const scriptId = isScript ? `script_${currentId}` : undefined;

    if (isScript) {
      scripts.push({
        id: scriptId!,
        name,
        className: className as ScriptClassName,
        path: currentPath,
        parentName,
        parentClass,
        source,
        disabled,
        lineCount: source.length === 0 ? 0 : source.split(/\r?\n/).length,
        charCount: source.length,
      });
    }

    const childrenNodes = childItemWrappers.map((childWrapper) =>
      visitItem(childWrapper, currentPath, name, className)
    );

    return {
      id: currentId,
      name,
      className,
      path: currentPath,
      isScript,
      scriptId,
      flaggedCount: 0,
      children: childrenNodes,
    };
  }

  const hierarchy: HierarchyNode[] = [];
  for (const node of rootChildren) {
    if ('Item' in node) {
      hierarchy.push(visitItem(node, '', 'DataModel', 'DataModel'));
    }
  }

  return {
    format: 'xml',
    totalInstances,
    scripts,
    hierarchy,
  };
}

/**
 * Parses a Roblox .rbxm, .rbxmx, .rbxl, or .rbxlx buffer without executing any Luau code.
 */
export function parseRobloxFile(buffer: Buffer): ParsedRobloxModel {
  if (!buffer || buffer.length === 0) {
    throw new Error('Uploaded file is empty.');
  }

  if (buffer.length >= RBX_BINARY_MAGIC.length && buffer.subarray(0, RBX_BINARY_MAGIC.length).equals(RBX_BINARY_MAGIC)) {
    return parseBinaryRobloxBuffer(buffer);
  }

  const text = buffer.toString('utf8').replace(/^\uFEFF/, '').trimStart();
  if (text.startsWith('<roblox')) {
    return parseXmlRobloxBuffer(text);
  }

  throw new Error('Unrecognized Roblox file format. Expected binary (.rbxm/.rbxl) or XML (.rbxmx/.rbxlx).');
}

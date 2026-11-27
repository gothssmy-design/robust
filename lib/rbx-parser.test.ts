import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRobloxFile } from './rbx-parser';

function writeInterleavedInt32(values: number[], cumulativeDelta = false): Buffer {
  const count = values.length;
  const out = Buffer.alloc(count * 4);
  let prev = 0;
  for (let i = 0; i < count; i++) {
    const val = cumulativeDelta ? values[i] - prev : values[i];
    if (cumulativeDelta) prev = values[i];
    const zigzag = ((val << 1) ^ (val >> 31)) >>> 0;
    out[i] = (zigzag >>> 24) & 0xff;
    out[count + i] = (zigzag >>> 16) & 0xff;
    out[count * 2 + i] = (zigzag >>> 8) & 0xff;
    out[count * 3 + i] = zigzag & 0xff;
  }
  return out;
}

function rbxStr(str: string): Buffer {
  const strBuf = Buffer.from(str, 'utf8');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32LE(strBuf.length, 0);
  return Buffer.concat([lenBuf, strBuf]);
}

function makeChunk(type: string, data: Buffer): Buffer {
  const header = Buffer.alloc(16);
  header.write(type, 0, 4, 'ascii');
  header.writeUInt32LE(0, 4); // uncompressed
  header.writeUInt32LE(data.length, 8);
  header.writeUInt32LE(0, 12);
  return Buffer.concat([header, data]);
}

function buildSyntheticBinaryRbxm(): Buffer {
  const magic = Buffer.from([
    0x3c, 0x72, 0x6f, 0x62, 0x6c, 0x6f, 0x78, 0x21,
    0x89, 0xff, 0x0d, 0x0a, 0x1a, 0x0a,
  ]);
  const headerRest = Buffer.alloc(18);
  headerRest.writeUInt16LE(0, 0); // version
  headerRest.writeInt32LE(2, 2); // 2 classes
  headerRest.writeInt32LE(2, 6); // 2 instances

  // Class 0: Weld (referent 1)
  const inst0Header = Buffer.alloc(4);
  inst0Header.writeUInt32LE(0, 0);
  const inst0Count = Buffer.alloc(5);
  inst0Count[0] = 0; // objectFormat
  inst0Count.writeUInt32LE(1, 1);
  const inst0 = makeChunk(
    'INST',
    Buffer.concat([inst0Header, rbxStr('Weld'), inst0Count, writeInterleavedInt32([1], true)])
  );

  // Class 1: Script (referent 2)
  const inst1Header = Buffer.alloc(4);
  inst1Header.writeUInt32LE(1, 0);
  const inst1Count = Buffer.alloc(5);
  inst1Count[0] = 0;
  inst1Count.writeUInt32LE(1, 1);
  const inst1 = makeChunk(
    'INST',
    Buffer.concat([inst1Header, rbxStr('Script'), inst1Count, writeInterleavedInt32([2], true)])
  );

  // PROP Name for class 0
  const prop0Header = Buffer.alloc(4);
  prop0Header.writeUInt32LE(0, 0);
  const prop0 = makeChunk(
    'PROP',
    Buffer.concat([prop0Header, rbxStr('Name'), Buffer.from([0x01]), rbxStr('PartWeld')])
  );

  // PROP Name & Source for class 1
  const prop1Header = Buffer.alloc(4);
  prop1Header.writeUInt32LE(1, 0);
  const prop1Name = makeChunk(
    'PROP',
    Buffer.concat([prop1Header, rbxStr('Name'), Buffer.from([0x01]), rbxStr('WeldScript')])
  );
  const prop1Source = makeChunk(
    'PROP',
    Buffer.concat([prop1Header, rbxStr('Source'), Buffer.from([0x01]), rbxStr('require(1337999)')])
  );

  // PRNT: child 1 -> parent -1, child 2 -> parent 1
  const prntMeta = Buffer.alloc(5);
  prntMeta[0] = 0;
  prntMeta.writeUInt32LE(2, 1);
  const prnt = makeChunk(
    'PRNT',
    Buffer.concat([
      prntMeta,
      writeInterleavedInt32([1, 2], true),
      writeInterleavedInt32([-1, 1], true),
    ])
  );

  const end = makeChunk('END\0', Buffer.alloc(0));

  return Buffer.concat([magic, headerRest, inst0, inst1, prop0, prop1Name, prop1Source, prnt, end]);
}

test('Parses XML .rbxmx files and preserves hierarchy paths and script sources', () => {
  const xml = `
  <roblox version="4">
    <Item class="Model" referent="RBX1">
      <Properties><string name="Name">TreeModel</string></Properties>
      <Item class="Part" referent="RBX2">
        <Properties><string name="Name">LeafPart</string></Properties>
        <Item class="Script" referent="RBX3">
          <Properties>
            <string name="Name">WeldScript</string>
            <ProtectedString name="Source"><![CDATA[require(44556677)]]></ProtectedString>
            <bool name="Disabled">false</bool>
          </Properties>
        </Item>
      </Item>
    </Item>
  </roblox>`;

  const parsed = parseRobloxFile(Buffer.from(xml, 'utf8'));
  assert.equal(parsed.format, 'xml');
  assert.equal(parsed.totalInstances, 3);
  assert.equal(parsed.scripts.length, 1);
  assert.equal(parsed.scripts[0].path, 'TreeModel.LeafPart.WeldScript');
  assert.equal(parsed.scripts[0].parentClass, 'Part');
  assert.equal(parsed.scripts[0].source, 'require(44556677)');
});

test('Parses binary .rbxm files and reconstructs parent-child hierarchy and script source', () => {
  const binaryBuf = buildSyntheticBinaryRbxm();
  const parsed = parseRobloxFile(binaryBuf);
  assert.equal(parsed.format, 'binary');
  assert.equal(parsed.totalInstances, 2);
  assert.equal(parsed.scripts.length, 1);
  assert.equal(parsed.scripts[0].name, 'WeldScript');
  assert.equal(parsed.scripts[0].path, 'PartWeld.WeldScript');
  assert.equal(parsed.scripts[0].parentClass, 'Weld');
  assert.equal(parsed.scripts[0].source, 'require(1337999)');
});

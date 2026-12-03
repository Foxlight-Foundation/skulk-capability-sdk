import assert from 'node:assert/strict';
import {once} from 'node:events';
import {readFileSync, rmSync} from 'node:fs';
import {createRequire} from 'node:module';
import {createServer} from 'node:net';
import {test} from 'node:test';
import {localEndpoint} from './_local_endpoint.mjs';
const native = createRequire(import.meta.url)('../dist/kernel.node');
const fixture = JSON.parse(readFileSync(new URL('../../../contracts/discovery-v1-cases.json', import.meta.url), 'utf8'));
const template = JSON.parse(readFileSync(new URL('../../../contracts/discovery-offer.json', import.meta.url), 'utf8'));
for (const [count, rich, depth] of [[64, true, 0], [1000, false, 0], [1, false, 62]]) {
  test(`directory outer budget admits ${count} valid ${depth ? 'deep' : rich ? 'rich' : 'simple'} offers`, () => {
    const offer = structuredClone(template);
    if (rich) {
      offer.descriptor.input_schema = {type: "object", properties: {selection: {enum: Array.from({length:512}, (_, i) => i)}}};
    }
    if (depth) {
      let nested = 0;
      for (let i=0;i<depth;i++) nested = [nested];
      offer.descriptor.input_schema.default = nested;
    }
    if (rich || depth) offer.target.descriptor_revision = native.portableV2ContractDigest('Descriptor', JSON.stringify(offer.descriptor));
    const body = Buffer.from(JSON.stringify(Array.from({length:count}, (_, i) => ({...offer, plugin_id:`managed.example${i}`}))));
    const probe = fixture.cases[0].request;
    const query = native.discoveryRequest(probe.startup, probe.context, probe.parent, '1');
    const metadata = native.decodeDiscoveryFrame(query).metadata.toString('utf8');
    const reply = native.discoveryReply(probe.startup, metadata, body, null);
    const result = native.discoveryResponse(probe.startup, metadata, reply);
    assert.equal(result.error ?? null, null);
    assert.deepEqual(result.payload, body);
  });
}

test('discovery exchange functions exchange framed replies and cancel silent servers cleanly', async () => {
  const {root, path, listenPath} = localEndpoint('skulk-disc-ex-', 'discovery.sock');
  const startupObj = JSON.parse(fixture.cases[0].request.startup);
  startupObj.socket = path.replace(/discovery\.sock$/, 'control.sock');
  const startup = native.managedV2ContractJson('Startup', JSON.stringify(startupObj)).toString('utf8');
  const context = fixture.cases[0].request.context;
  const parent = fixture.cases[0].request.parent;
  const packet = native.discoveryRequest(startup, context, parent, '1');
  const reqMeta = native.decodeDiscoveryFrame(packet).metadata.toString('utf8');
  const validReply = native.discoveryReply(startup, reqMeta, Buffer.from('[]'), null);

  try {
    // Missing endpoint -> ENOENT
    const missingId = native.openDiscoveryExchange();
    try {
      await assert.rejects(native.executeDiscoveryExchange(missingId, startup, packet, 2.0), /ENOENT/);
    } finally {
      native.closeDiscoveryExchange(missingId);
    }

    // Pre-closed exchange -> ECANCELLED
    const preClosedId = native.openDiscoveryExchange();
    native.closeDiscoveryExchange(preClosedId);
    await assert.rejects(native.executeDiscoveryExchange(preClosedId, startup, packet, 2.0), /ECANCELLED/);

    // Roundtrip exchange
    let silent = false;
    const sockets = new Set();
    const server = createServer({allowHalfOpen: true}, sock => {
      sockets.add(sock);
      sock.on('close', () => sockets.delete(sock));
      let buf = Buffer.alloc(0);
      sock.on('data', chunk => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= 4) {
          const len = buf.readUInt32BE(0);
          if (buf.length >= 4 + len && !silent) {
            sock.end(validReply);
          }
        }
      });
    });
    server.listen(listenPath);
    await once(server, 'listening');
    try {
      const exId = native.openDiscoveryExchange();
      const raw = await native.executeDiscoveryExchange(exId, startup, packet, 5.0);
      native.closeDiscoveryExchange(exId);
      const decoded = native.discoveryResponse(startup, reqMeta, raw);
      assert.equal(decoded.error ?? null, null);
      assert.equal(decoded.payload.toString('utf8'), '[]');

      // Cancellation while server stays silent
      silent = true;
      const cancelId = native.openDiscoveryExchange();
      setTimeout(() => native.closeDiscoveryExchange(cancelId), 40);
      await assert.rejects(native.executeDiscoveryExchange(cancelId, startup, packet, 10.0), /ECANCELLED/);
    } finally {
      for (const s of sockets) s.destroy();
      server.close();
      await once(server, 'close');
    }
  } finally {
    rmSync(root, {recursive: true, force: true});
  }
});

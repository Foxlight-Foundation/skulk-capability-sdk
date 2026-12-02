import {execFileSync} from 'node:child_process';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {basename, join} from 'node:path';

let cachedSid = null;
function currentSid() {
  if (cachedSid === null) {
    const out = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {encoding: 'utf8'}).trim();
    const match = out.match(/"(S-1-[^"]+)"/);
    if (!match) throw new Error('unable to resolve Windows user SID');
    cachedSid = match[1];
  }
  return cachedSid;
}

export function tempRoot(prefix) {
  const base = process.platform === 'win32' ? tmpdir() : '/tmp';
  return mkdtempSync(join(base, prefix));
}

export function localEndpoint(prefix, name = 'sock') {
  const root = tempRoot(prefix);
  const path = join(root, name);
  const listenPath = process.platform === 'win32'
    ? `\\\\.\\pipe\\${basename(root)}-${currentSid()}-${name}`
    : path;
  return {root, path, listenPath};
}

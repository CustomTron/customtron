/**
 * CustomTron — combine.js tests
 *
 * No dependencies: only Node's built-in modules. Run with:  node test/combine.test.js
 *
 * What is checked:
 *  1. Key combination (mod N) and TRON address derivation against reference addresses
 *     that were computed with an independent implementation (python-ecdsa + keccak).
 *  2. The encrypted path: a server half encrypted here with Node's own ECDH (OpenSSL),
 *     then decrypted and combined by combine.js.
 *  3. Every way of passing the Generation Private Key: stdin, file, legacy argument.
 *  4. Failure cases exit with code 1.
 */

'use strict';

const { spawnSync } = require('child_process');
const crypto = require('crypto');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const SCRIPT = path.join(__dirname, '..', 'combine.js');
const N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
const hex64 = (n) => n.toString(16).padStart(64, '0');

// Reference vectors (addresses verified independently)
const V = [
  { name: '1 + 1 = 2', client: hex64(1n), server: hex64(1n),
    final: hex64(2n), address: 'TDvSsdrNM5eeXNL3czpa6AxLDHZA9nwe9K' },
  { name: 'aa.. + 55.. wraps past N', client: 'a'.repeat(64), server: '5'.repeat(64),
    final: '000000000000000000000000000000014551231950b75fc4402da1732fc9bebe', address: 'TSrCk3n9VDyDYtdGnTigc7mTLEUEGwcGPm' },
  { name: '(N-1) + 2 = 1 mod N', client: hex64(N - 1n), server: hex64(2n),
    final: hex64(1n), address: 'TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC' },
];

function run(args, input) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { input: input === undefined ? '' : input, encoding: 'utf8' });
}

// Encrypt a server half for the holder of clientPrivHex, the way the service does:
// blob = ephPub(65) || iv(16) || tag(16) || AES-256-GCM(HKDF-SHA256(ephPub || sharedPoint))
function encryptForClient(clientPrivHex, plaintext) {
  const client = crypto.createECDH('secp256k1');
  client.setPrivateKey(Buffer.from(clientPrivHex, 'hex'));
  const eph = crypto.createECDH('secp256k1');
  eph.generateKeys();
  const ephPub = eph.getPublicKey();
  // full shared point = (ephPriv * clientPriv mod N) * G
  const prod = (BigInt('0x' + eph.getPrivateKey('hex')) * BigInt('0x' + clientPrivHex)) % N;
  const sp = crypto.createECDH('secp256k1');
  sp.setPrivateKey(Buffer.from(hex64(prod), 'hex'));
  const sharedPoint = sp.getPublicKey();
  assert(eph.computeSecret(client.getPublicKey()).equals(sharedPoint.subarray(1, 33)), 'ECDH cross-check failed');
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ephPub, sharedPoint]), Buffer.alloc(0), Buffer.alloc(0), 32));
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([c.update(plaintext, 'utf8'), c.final()]);
  return Buffer.concat([ephPub, iv, c.getAuthTag(), body]).toString('base64');
}

const tests = [];
const test = (name, fn) => tests.push({ name, fn });

for (const v of V) {
  test('stdin key, plaintext server half: ' + v.name, () => {
    const r = run(['--server-privkey', v.server, '--expected-address', v.address], v.client + '\n');
    assert.strictEqual(r.status, 0, r.stderr);
    assert(r.stdout.includes(v.final), 'final key differs');
    assert(r.stdout.includes('MATCH') && !r.stdout.includes('MISMATCH'));
    assert(!r.stderr.includes('Warning'), 'unexpected warning');
  });
  test('stdin key, encrypted server half: ' + v.name, () => {
    const blob = encryptForClient(v.client, v.server);
    const r = run(['--encrypted-server-priv', blob, '--expected-address', v.address], v.client + '\n');
    assert.strictEqual(r.status, 0, r.stderr);
    assert(r.stdout.includes(v.final), 'final key differs');
  });
}

test('key from file', () => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ct-')), 'key.txt');
  fs.writeFileSync(f, '0x' + V[0].client.toUpperCase() + '\n', { mode: 0o600 });
  const r = run(['--client-privkey-file', f, '--server-privkey', V[0].server, '--expected-address', V[0].address]);
  fs.rmSync(path.dirname(f), { recursive: true, force: true });
  assert.strictEqual(r.status, 0, r.stderr);
});

test('legacy argument still works and warns', () => {
  const r = run(['--client-privkey', V[0].client, '--server-privkey', V[0].server, '--expected-address', V[0].address]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert(r.stderr.includes('Warning'), 'no warning printed');
});

test('wrong expected address -> exit 1', () => {
  const r = run(['--server-privkey', V[0].server, '--expected-address', V[2].address], V[0].client + '\n');
  assert.strictEqual(r.status, 1);
  assert(r.stdout.includes('MISMATCH'));
});

test('wrong key for the encrypted half -> exit 1', () => {
  const blob = encryptForClient(V[0].client, V[0].server);
  const r = run(['--encrypted-server-priv', blob, '--expected-address', V[0].address], hex64(7n) + '\n');
  assert.strictEqual(r.status, 1);
  assert(r.stderr.includes('failed to decrypt'));
});

test('malformed key -> exit 1', () => {
  const r = run(['--server-privkey', V[0].server], 'not-a-key\n');
  assert.strictEqual(r.status, 1);
});

test('empty stdin -> exit 1', () => {
  const r = run(['--server-privkey', V[0].server], '');
  assert.strictEqual(r.status, 1);
});

test('halves that sum to zero -> exit 1', () => {
  const r = run(['--server-privkey', hex64(N - 1n)], hex64(1n) + '\n');
  assert.strictEqual(r.status, 1);
});

test('no server half given -> exit 1 before asking for the key', () => {
  const r = run([], V[0].client + '\n');
  assert.strictEqual(r.status, 1);
});

let passed = 0;
let failed = 0;
for (const t of tests) {
  try {
    t.fn();
    console.log('  PASS  ' + t.name);
    passed++;
  } catch (e) {
    console.log('  FAIL  ' + t.name);
    console.log('        ' + String(e.message).split('\n')[0]);
    failed++;
  }
}
console.log('');
console.log('  Results: ' + passed + ' passed, ' + failed + ' failed');
if (failed > 0) process.exit(1);

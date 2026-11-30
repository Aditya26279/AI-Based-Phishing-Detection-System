import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { link, mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { MAX_BYTES, extractFeatures, extractUrls, parseMessage, scan, validateModel, verdictFor } from '../src/detector.js';
import { makeService } from '../src/service.js';
import { evaluate, loadRows, train } from '../src/training.js';
import { processInbox, writeAtomic } from '../src/worker.js';

const fixture = name => new URL('../' + name, import.meta.url);
const json = async name => JSON.parse(await readFile(fixture(name), 'utf8'));
const model = validateModel(await json('data/model.json'));

test('finite-state scanner accepts HTTP(S) and preserves IPv6 and user-info', () => {
  const text = 'xhttps://ignored.example <HTTP://docs.example/a>, (https://[::1]/x). ' +
    'https://label.example@xn--bcher-kva.example/ ftp://ignored.example.';
  const urls = extractUrls(text);
  assert.deepEqual(urls.map(url => url.hostname), ['docs.example', '[::1]', 'xn--bcher-kva.example']);
  assert.equal(urls[2].username, 'label.example');
  assert.equal(extractUrls('http://[invalid https://valid.example/').at(-1).hostname, 'valid.example');
});

test('scanner evaluates links beyond the old cap and preserves punctuation within destinations', () => {
  const prefix = 'https://safe.example '.repeat(80);
  const text = prefix + '(https://safe.example(label)@other.example/a(b)).';
  const urls = extractUrls(text);
  assert.equal(urls.length, 81);
  assert.equal(urls.at(-1).href, 'https://safe.example(label)@other.example/a(b)');
  const features = extractFeatures({ from: 'user@safe.example', subject: '', body: text, replyTo: '' });
  assert.equal(features.externalLink, true);
  assert.equal(features.urlUserInfo, true);
  assert.equal(extractUrls('https://person@[2001:db8::1]/').at(0).hostname, '[2001:db8::1]');
  const path = '/x' + '!'.repeat(40000) + 'a';
  assert.equal(extractUrls('https://safe.example' + path).at(0).pathname, path);
});

test('verdicts match the included examples and scores use documented cutoffs', async () => {
  for (const [file, verdict] of [['legitimate', 'low_risk'], ['review', 'review'], ['phishing', 'phishing']]) {
    const result = scan(await json('examples/' + file + '.json'), model);
    assert.equal(result.verdict, verdict);
    assert.equal(verdictFor(result.score), verdict);
    assert.equal(result.modelVersion, 1);
  }
  const phishing = parseMessage(await readFile(fixture('examples/phishing.json')));
  const result = scan(phishing, model);
  assert.equal(extractFeatures(phishing).ipHost, true);
  assert.ok(result.signals.some(signal => signal.feature === 'replyMismatch'));
  assert.doesNotMatch(JSON.stringify(result), /sycamore|203\.0\.113\.8/u);
  assert.deepEqual([0.4499, 0.45, 0.7999, 0.8].map(verdictFor), ['low_risk', 'review', 'review', 'phishing']);
});

test('invalid UTF-8, schema, and oversized input are rejected', () => {
  assert.throws(() => parseMessage(Buffer.from([0xff])), /valid UTF-8/u);
  assert.throws(() => parseMessage(Buffer.from('{"unexpected":true}')), /Unknown message field/u);
  assert.throws(() => parseMessage(Buffer.from('{"subject":"  "}')), /nonempty/u);
  assert.throws(() => parseMessage(Buffer.alloc(MAX_BYTES + 1)), /64 KiB/u);
  assert.throws(() => validateModel({ ...model, weights: [null] }), /Invalid model/u);
  assert.throws(() => validateModel({ ...model, weights: Array(model.features.length) }), /Invalid model/u);
  assert.throws(() => validateModel({ ...model, intercept: Number.MAX_VALUE }), /Invalid model/u);
});

test('dataset loader accepts a UTF-8 BOM and rejects invalid encoding and oversized messages', async t => {
  const root = await mkdtemp(join(tmpdir(), 'phishguard-data-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'train.jsonl');
  const original = await readFile(fixture('data/demo-train.jsonl'), 'utf8');
  await writeFile(input, '\uFEFF' + original);
  assert.equal((await loadRows(input)).length, 44);
  const outputCollision = spawnSync(process.execPath, [
    fileURLToPath(fixture('src/cli.js')), 'train', input, input,
  ], { encoding: 'utf8' });
  assert.equal(outputCollision.status, 1);
  assert.match(outputCollision.stderr, /Model output must be separate/u);
  assert.equal(await readFile(input, 'utf8'), '\uFEFF' + original);
  await writeFile(input, Buffer.from([0xff]));
  await assert.rejects(loadRows(input), /valid UTF-8/u);
  await writeFile(input, JSON.stringify({ label: 1, message: { body: 'é'.repeat(40000) } }));
  await assert.rejects(loadRows(input), /Message exceeds 64 KiB/u);
});

test('training reproduces the bundled model and reports holdout outcomes', async () => {
  const training = await loadRows(fixture('data/demo-train.jsonl'));
  const holdout = await loadRows(fixture('data/demo-holdout.jsonl'));
  const reproduced = train(training);
  assert.deepEqual(reproduced.features, model.features);
  assert.ok(Math.abs(reproduced.intercept - model.intercept) < 1e-12);
  assert.ok(reproduced.weights.every((weight, i) => Math.abs(weight - model.weights[i]) < 1e-12));
  const report = evaluate(holdout, model);
  assert.equal(report.messages, 14);
  assert.deepEqual(report.counts.phishing, { low_risk: 1, review: 2, phishing: 4 });
  assert.deepEqual(report.counts.legitimate, { low_risk: 5, review: 0, phishing: 2 });
});

function postInChunks(url, token) {
  return new Promise((resolve, reject) => {
    const req = request(url, {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    }, res => {
      res.resume();
      res.once('end', () => resolve(res.statusCode));
      res.once('error', reject);
    });
    req.once('error', reject);
    req.write(Buffer.alloc(MAX_BYTES, 97));
    req.end('a');
  });
}

test('HTTP API authenticates requests, validates input, and caps chunked bodies', async t => {
  const token = 'test-token-used-only-in-fixture';
  const server = makeService(model, token).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const url = base + '/scan';
  const headers = { authorization: 'Bearer ' + token, 'content-type': 'application/json' };
  assert.deepEqual(await (await fetch(base + '/health')).json(), { status: 'ok' });
  assert.equal((await fetch(url, { method: 'POST' })).status, 401);
  assert.equal((await fetch(url, { method: 'POST', headers: { authorization: headers.authorization } })).status, 415);
  assert.equal((await fetch(url, {
    method: 'POST', headers: { ...headers, 'content-encoding': 'gzip' }, body: '{}',
  })).status, 415);
  assert.equal((await fetch(url, { method: 'POST', headers, body: '{' })).status, 400);
  assert.equal((await fetch(url, { method: 'POST', headers, body: 'a'.repeat(MAX_BYTES + 1) })).status, 413);
  assert.equal(await postInChunks(url, token), 413);
  const body = await readFile(fixture('examples/phishing.json'), 'utf8');
  const res = await fetch(url, { method: 'POST', headers, body });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal((await res.json()).verdict, 'phishing');
});

function requestWithContinue(url, headers, body) {
  return new Promise((resolve, reject) => {
    let continued = false;
    const req = request(url, {
      method: 'POST', headers: { expect: '100-continue', 'content-length': Buffer.byteLength(body), ...headers },
    }, res => {
      res.resume();
      res.once('end', () => {
        resolve({ status: res.statusCode, continued });
        req.destroy();
      });
      res.once('error', reject);
    });
    req.once('error', reject);
    req.once('continue', () => { continued = true; req.end(body); });
    req.flushHeaders();
  });
}

test('tokenless API requires a local Host and rejects invalid requests before reading bodies', async t => {
  const server = makeService(model).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = 'http://127.0.0.1:' + server.address().port + '/scan';
  const body = JSON.stringify({ subject: 'Hello' });
  const headers = { 'content-type': 'application/json' };
  assert.deepEqual(await requestWithContinue(url, { ...headers, host: 'other.example' }, body),
    { status: 403, continued: false });
  assert.deepEqual(await requestWithContinue(url, headers, 'a'.repeat(MAX_BYTES + 1)),
    { status: 413, continued: false });
  assert.deepEqual(await requestWithContinue(url, headers, body),
    { status: 200, continued: true });
});

test('concurrent inbox passes write one receipt per file and retain originals', async t => {
  const root = await mkdtemp(join(tmpdir(), 'phishguard-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const inbox = join(root, 'inbox');
  const results = join(root, 'results');
  await mkdir(inbox);
  for (const name of ['phishing', 'review', 'legitimate']) {
    await writeFile(join(inbox, name + '.json'), await readFile(fixture('examples/' + name + '.json')));
  }
  await writeFile(join(inbox, 'invalid.json'), '{');
  await writeFile(join(inbox, 'oversized.json'), Buffer.alloc(MAX_BYTES + 1));
  await writeFile(join(inbox, '.staging.json'), '{');
  const passes = await Promise.all([processInbox(inbox, results, model), processInbox(inbox, results, model)]);
  assert.equal(passes.reduce((sum, pass) => sum + pass.written, 0), 5);
  assert.deepEqual(await processInbox(inbox, results, model), { written: 0, skipped: 5 });
  const receipts = await Promise.all((await readdir(results)).map(async name =>
    JSON.parse(await readFile(join(results, name), 'utf8'))));
  const routes = Object.fromEntries(receipts.map(receipt => [receipt.source, receipt.route]));
  assert.deepEqual(routes, {
    'phishing.json': 'security-review', 'review.json': 'manual-review',
    'legitimate.json': 'routine', 'invalid.json': 'input-error', 'oversized.json': 'input-error',
  });
  assert.equal((await readdir(inbox)).length, 6);
});

test('worker skips hardlinked input and continues processing ordinary files', async t => {
  const root = await mkdtemp(join(tmpdir(), 'phishguard-links-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const inbox = join(root, 'inbox');
  const results = join(root, 'results');
  await mkdir(inbox);
  const body = await readFile(fixture('examples/phishing.json'), 'utf8');
  const original = join(root, 'original.json');
  await writeFile(original, body);
  await link(original, join(inbox, 'linked.json'));
  await writeFile(join(inbox, 'ordinary.json'), body);
  assert.deepEqual(await processInbox(inbox, results, model), { written: 1, skipped: 0, unreadable: 1 });
  const [receipt] = await readdir(results);
  assert.equal(JSON.parse(await readFile(join(results, receipt), 'utf8')).source, 'ordinary.json');
  await assert.rejects(processInbox(inbox, inbox, model), /different directories/u);
  const invalid = {};
  invalid.self = invalid;
  await assert.rejects(writeAtomic(join(results, 'invalid.json'), invalid), /circular/u);
  assert.deepEqual(await readdir(results), [receipt]);
});


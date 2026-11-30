import { readFile, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { setTimeout } from 'node:timers/promises';
import { parseMessage, scan, validateModel } from './detector.js';
import { makeService } from './service.js';
import { evaluate, loadRows, train } from './training.js';
import { processInbox, readInput, writeAtomic } from './worker.js';

const modelPath = process.env.MODEL_PATH || fileURLToPath(new URL('../data/model.json', import.meta.url));
const print = value => console.log(JSON.stringify(value, null, 2));
const usage = [
  'node src/cli.js scan MESSAGE.json',
  'node src/cli.js train TRAIN.jsonl MODEL.json [HOLDOUT.jsonl]',
  'node src/cli.js evaluate HOLDOUT.jsonl',
  'node src/cli.js serve',
  'node src/cli.js worker INBOX RESULTS [--watch]',
].join('\n');

async function getModel() {
  return validateModel(JSON.parse(await readFile(modelPath, 'utf8')));
}

async function protectDatasets(modelOutput, inputPaths) {
  const output = await stat(modelOutput, { bigint: true }).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  if (!output) return;
  for (const path of inputPaths) {
    const input = await stat(path, { bigint: true });
    if (input.dev === output.dev && input.ino === output.ino) {
      throw new Error('Model output must be separate from the training and holdout files');
    }
  }
}

async function main([command, ...args]) {
  if (!command || command === '--help') {
    console.log(usage);
    return;
  }
  if (command === 'scan' && args.length === 1) {
    print(scan(parseMessage(await readInput(args[0])), await getModel()));
  } else if (command === 'train' && (args.length === 2 || args.length === 3)) {
    await protectDatasets(args[1], [args[0], ...args.slice(2)]);
    const model = train(await loadRows(args[0]));
    const metrics = args[2] ? evaluate(await loadRows(args[2]), model) : undefined;
    await writeAtomic(args[1], model);
    print({ model: args[1], metrics });
  } else if (command === 'evaluate' && args.length === 1) {
    print(evaluate(await loadRows(args[0]), await getModel()));
  } else if (command === 'serve' && args.length === 0) {
    const host = process.env.HOST || '127.0.0.1';
    const port = Number(process.env.PORT ?? 8080);
    const token = process.env.PHISH_TOKEN ?? '';
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid PORT');
    if (token && !/^[A-Za-z0-9._~-]{24,512}$/u.test(token)) {
      throw new Error('PHISH_TOKEN must contain 24–512 URL-safe characters');
    }
    if (!['127.0.0.1', '::1'].includes(host) && !token) {
      throw new Error('PHISH_TOKEN is required for a non-loopback bind');
    }
    const server = makeService(await getModel(), token);
    server.once('error', error => { console.error(error.message); process.exitCode = 1; });
    server.listen(port, host, () => {
      const address = server.address();
      const hostname = address.family === 'IPv6' ? '[' + address.address + ']' : address.address;
      console.log('Listening at http://' + hostname + ':' + address.port);
    });
    for (const signal of ['SIGINT', 'SIGTERM']) {
      process.once(signal, () => server.close());
    }
  } else if (command === 'worker' && (args.length === 2 || (args.length === 3 && args[2] === '--watch'))) {
    const model = await getModel();
    if (!args[2]) {
      print(await processInbox(args[0], args[1], model));
      return;
    }
    const controller = new AbortController();
    for (const signal of ['SIGINT', 'SIGTERM']) {
      process.once(signal, () => controller.abort());
    }
    let lastUnreadable = 0;
    while (!controller.signal.aborted) {
      const result = await processInbox(args[0], args[1], model);
      if (result.written) print(result);
      const unreadable = result.unreadable ?? 0;
      if (unreadable !== lastUnreadable) {
        console.error('Inbox files skipped because they could not be safely read: ' + unreadable);
        lastUnreadable = unreadable;
      }
      await setTimeout(2000, undefined, { signal: controller.signal }).catch(error => {
        if (error.name !== 'AbortError') throw error;
      });
    }
  } else {
    throw new Error(usage);
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});


import { readFile } from 'node:fs/promises';
import { extractFeatures, featureNames, MAX_BYTES, sigmoid, validateMessage, scan } from './detector.js';

export async function loadRows(path) {
  const input = await readFile(path);
  let lines;
  try {
    lines = new TextDecoder('utf-8', { fatal: true }).decode(input).split(/\r?\n/u);
  } catch {
    throw new Error(path + ' must contain valid UTF-8');
  }
  const rows = [];
  for (const [i, line] of lines.entries()) {
    if (!line.trim()) continue;
    let row;
    try {
      row = JSON.parse(line);
    } catch {
      throw new Error(path + ':' + (i + 1) + ' Expected a JSON record');
    }
    try {
      const { label, message } = row ?? {};
      if (label !== 0 && label !== 1) throw new Error('Label must be 0 or 1');
      const validated = validateMessage(message);
      if (Buffer.byteLength(JSON.stringify(message)) > MAX_BYTES) {
        throw new Error('Message exceeds 64 KiB');
      }
      rows.push({ label, message: validated });
    } catch (error) {
      throw new Error(path + ':' + (i + 1) + ' ' + error.message);
    }
  }
  if (new Set(rows.map(row => row.label)).size !== 2) {
    throw new Error('A dataset must include both classes');
  }
  return rows;
}

export function train(rows) {
  const examples = rows.map(({ message, label }) => {
    const features = extractFeatures(message);
    return { label, x: featureNames.map(name => Number(Boolean(features[name]))) };
  });
  const weights = featureNames.map(() => 0);
  let intercept = 0;

  // Batch gradient descent on binary cross-entropy with an L2 penalty.
  for (let step = 0; step < 1600; step++) {
    const gradients = weights.map(() => 0);
    let biasGradient = 0;
    for (const { label, x } of examples) {
      const residual = sigmoid(x.reduce((z, value, j) => z + value * weights[j], intercept)) - label;
      biasGradient += residual;
      x.forEach((value, j) => { gradients[j] += residual * value; });
    }
    intercept -= 0.25 * biasGradient / examples.length;
    weights.forEach((weight, j) => {
      weights[j] -= 0.25 * (gradients[j] / examples.length + 0.01 * weight);
    });
  }
  return { version: 1, algorithm: 'logistic-regression', features: featureNames, intercept, weights };
}

function ratio(numerator, denominator) {
  return denominator ? Number((numerator / denominator).toFixed(4)) : null;
}

export function evaluate(rows, model) {
  const counts = { phishing: { low_risk: 0, review: 0, phishing: 0 },
    legitimate: { low_risk: 0, review: 0, phishing: 0 } };
  for (const { message, label } of rows) {
    counts[label ? 'phishing' : 'legitimate'][scan(message, model).verdict]++;
  }
  const tp = counts.phishing.phishing;
  const fp = counts.legitimate.phishing;
  const positives = Object.values(counts.phishing).reduce((sum, count) => sum + count, 0);
  const reviews = counts.phishing.review + counts.legitimate.review;
  return {
    messages: rows.length, counts,
    phishingPrecision: ratio(tp, tp + fp),
    phishingRecall: ratio(tp, positives),
    phishingOrReviewRecall: ratio(tp + counts.phishing.review, positives),
    reviewRate: ratio(reviews, rows.length),
  };
}


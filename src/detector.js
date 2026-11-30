import { domainToUnicode } from 'node:url';
import { isIP } from 'node:net';

export const MAX_BYTES = 64 * 1024;
const fieldLimits = { from: 320, replyTo: 320, subject: 1000, body: 48000 };

// A finite-state recognizer for URL scheme prefixes. The terminal state accepts
// the scheme; the WHATWG URL parser validates and normalizes the complete token.
const transitions = [
  { h: 1 }, { t: 2 }, { t: 3 }, { p: 4 },
  { s: 5, ':': 6 }, { ':': 6 }, { '/': 7 }, { '/': 8 },
];
const boundary = /[\s<>"'\x60]/u;
const trailingPunctuation = /[.,!?;:]/u;
const pairs = { '(': ')', '[': ']', '{': '}' };

export function extractUrls(input) {
  const urls = [];
  for (let start = 0; start < input.length; start++) {
    if (start > 0 && /[a-z0-9+.-]/i.test(input[start - 1])) continue;
    if (input[start] !== 'h' && input[start] !== 'H') continue;
    let state = 0;
    let end = start;
    while (state !== 8 && end < input.length) {
      state = transitions[state][input[end++].toLowerCase()];
      if (state === undefined) break;
    }
    if (state !== 8) continue;
    // Keep balanced punctuation inside a URL, including IPv6 host brackets.
    // Stop at an unmatched closer from surrounding prose or Markdown.
    const closing = [];
    while (end < input.length && !boundary.test(input[end])) {
      const character = input[end];
      if (Object.hasOwn(pairs, character)) closing.push(pairs[character]);
      if (character === ')' || character === ']' || character === '}') {
        if (closing.at(-1) !== character) break;
        closing.pop();
      }
      end++;
    }
    let tokenEnd = end;
    while (tokenEnd > start && trailingPunctuation.test(input[tokenEnd - 1])) tokenEnd--;
    const url = URL.parse(input.slice(start, tokenEnd));
    if (url) urls.push(url);
    start = end - 1;
  }
  return urls;
}

export class InputError extends Error {}

export function validateMessage(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new InputError('Expected a JSON message object');
  }
  for (const key of Object.keys(value)) {
    if (!Object.hasOwn(fieldLimits, key)) throw new InputError('Unknown message field');
  }
  const message = {};
  for (const [key, max] of Object.entries(fieldLimits)) {
    const field = Object.hasOwn(value, key) ? value[key] : '';
    if (typeof field !== 'string' || field.length > max) {
      throw new InputError(key + ' must be a string of at most ' + max + ' UTF-16 code units');
    }
    message[key] = field;
  }
  if (!message.subject.trim() && !message.body.trim()) {
    throw new InputError('A nonempty subject or body is required');
  }
  return message;
}

export function parseMessage(bytes) {
  if (bytes.length > MAX_BYTES) throw new InputError('Message exceeds 64 KiB');
  let value;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new InputError('Expected valid UTF-8 JSON');
  }
  return validateMessage(value);
}

const urgency = /\b(?:urgent|immediate(?:ly)?|final (?:notice|warning)|within \d+ hours?|act now|expires? today|suspend(?:ed|s|ing)?|lock(?:ed)?|limited time)\b/iu;
const credential = /\b(?:verif(?:y|ication) (?:your |the )?(?:identity|account|mailbox)|reset (?:your |the )?password|sign[ -]?in|log[ -]?in|credentials|one[ -]time (?:passcode|code)|security code|password)\b/iu;
const payment = /\b(?:wire transfer|bank details|payment details|gift cards?|pending payment|update (?:your )?(?:billing|payment)|unpaid invoice|refund)\b/iu;
const action = /\b(?:click|follow (?:the|this) link|open (?:the |this )?(?:link|form)|submit|confirm|verify|enter|provide|update|sign[ -]?in|log[ -]?in)\b/iu;

function addressDomain(header) {
  const angle = header.match(/<([^<>]+)>\s*$/u);
  const domain = (angle?.[1] ?? header).trim().match(/^[^\s@<>]+@([^\s@<>]+)$/u)?.[1];
  if (!domain) return '';
  try {
    const host = new URL('https://' + domain).hostname.replace(/\.$/u, '');
    return /^[\p{L}0-9.-]+$/iu.test(domain) ? host : '';
  } catch {
    return '';
  }
}

export const featureDescriptions = {
  externalLink: 'Contains an HTTP or HTTPS link on a different host from the sender',
  insecureLink: 'Contains an unencrypted HTTP link',
  ipHost: 'A URL uses an IP address in place of a domain',
  urlUserInfo: 'A URL contains a username or password before the destination host',
  internationalHost: 'A URL uses an internationalized domain',
  complexHost: 'A URL hostname contains several labels or hyphens',
  longLink: 'A URL exceeds 115 characters',
  replyMismatch: 'The From and Reply-To domains differ',
  urgency: 'Contains urgency or account-lockout language',
  credential: 'Mentions account verification, signing in, or credentials',
  payment: 'Mentions payment, banking details, gift cards, or a refund',
  credentialAction: 'Combines credential language with an action request and a link',
  paymentAction: 'Combines payment language with an action request and a link',
  urgentAction: 'Combines urgency with a credential or payment action request',
};

export function extractFeatures(message) {
  const text = message.subject + '\n' + message.body;
  const urls = extractUrls(text);
  const from = addressDomain(message.from);
  const reply = addressDomain(message.replyTo);
  const hosts = urls.map(url => url.hostname.toLowerCase().replace(/\.$/u, ''));
  const credentialWords = credential.test(text);
  const paymentWords = payment.test(text);
  const urgentWords = urgency.test(text);
  const actionWords = action.test(text);

  return {
    externalLink: hosts.some(host => from && host !== from && !host.endsWith('.' + from)),
    insecureLink: urls.some(url => url.protocol === 'http:'),
    ipHost: hosts.some(host => isIP(host.replace(/^\[|\]$/gu, '')) !== 0),
    urlUserInfo: urls.some(url => url.username || url.password),
    internationalHost: hosts.some(host => domainToUnicode(host) !== host),
    complexHost: hosts.some(host => host.split('.').length >= 5 || (host.match(/-/gu) ?? []).length >= 3),
    longLink: urls.some(url => url.href.length > 115),
    replyMismatch: Boolean(from && reply && from !== reply),
    urgency: urgentWords,
    credential: credentialWords,
    payment: paymentWords,
    credentialAction: credentialWords && actionWords && urls.length > 0,
    paymentAction: paymentWords && actionWords && urls.length > 0,
    urgentAction: urgentWords && actionWords && (credentialWords || paymentWords),
  };
}

export const featureNames = Object.keys(featureDescriptions);
export const sigmoid = value => 1 / (1 + Math.exp(-value));
const maxCoefficient = Number.MAX_VALUE / (featureNames.length + 2);
const validCoefficient = value => Number.isFinite(value) && Math.abs(value) <= maxCoefficient;

export function validateModel(model) {
  if (!model || model.version !== 1 ||
      !validCoefficient(model.intercept) ||
      !Array.isArray(model.features) ||
      model.features.length !== featureNames.length ||
      !featureNames.every((name, i) => model.features[i] === name) ||
      !Array.isArray(model.weights) || model.weights.length !== featureNames.length ||
      !featureNames.every((_, i) => validCoefficient(model.weights[i]))) {
    throw new Error('Invalid model format or feature schema');
  }
  return model;
}

export function verdictFor(score) {
  if (score >= 0.8) return 'phishing';
  if (score >= 0.45) return 'review';
  return 'low_risk';
}

export function scan(message, model) {
  const features = extractFeatures(validateMessage(message));
  const active = model.features.map((name, i) => ({
    name, active: Boolean(features[name]), weight: model.weights[i],
  })).filter(feature => feature.active);
  const probability = sigmoid(active.reduce((sum, feature) => sum + feature.weight, model.intercept));
  const score = Math.round(probability * 10000) / 10000;
  const verdict = verdictFor(score);
  const signals = active.filter(feature => feature.weight > 0)
    .sort((a, b) => b.weight - a.weight)
    .map(feature => ({ feature: feature.name, reason: featureDescriptions[feature.name] }));
  return { verdict, score, signals, modelVersion: model.version };
}


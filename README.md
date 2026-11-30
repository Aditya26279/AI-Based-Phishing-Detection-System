# AI-Based Phishing Detection System

AI-Based Phishing Detection System is a phishing triage prototype for email text and HTTP(S) links. A deterministic finite-state scanner finds URL scheme prefixes. A trained logistic regression model combines URL, sender, and text features into a score and a verdict. The same detector runs in a command-line scanner, an HTTP API, and a folder-based automation worker.

## Run the demo

Install Node.js 24 or later and open a terminal in the extracted `AI-Based Phishing Detection System` directory. The project uses Node's standard library and needs no package installation.

```sh
node src/cli.js scan examples/phishing.json
node src/cli.js scan examples/review.json
node src/cli.js scan examples/legitimate.json
npm test
```

The examples return `phishing`, `review`, and `low_risk` respectively. Every result includes a score from 0 to 1, the active features that raised the score, and the model schema version. The score represents the model's output on the provided features. It has no real-world calibration.

| Score | Verdict | Worker route |
| --- | --- | --- |
| 0.80 through 1.00 | `phishing` | `security-review` |
| 0.45 up to 0.80 | `review` | `manual-review` |
| Below 0.45 | `low_risk` | `routine` |

## How the six topics fit together

| Topic | Implementation |
| --- | --- |
| Theory of computation | A DFA accepts the URL schemes `http://` and `https://`, case-insensitively. It consumes `h`, `t`, `t`, `p`, and an optional `s`, then reaches its accepting state after `://`. A standard URL parser validates and normalizes each accepted token. |
| Artificial intelligence and machine learning | Fourteen binary features feed logistic regression. The training command learns weights from labeled messages with batch gradient descent, cross-entropy loss, and L2 regularization. A held-out data file measures the resulting verdicts. |
| Cybersecurity | Signals include IP-literal and internationalized hosts, URL user info, sender and reply-domain differences, and credential or payment requests. Scans run offline, leave links untouched, and omit message contents and destinations from the API response and worker receipts. |
| Cloud computing | A stateless HTTP service runs as a non-root user in a Docker image with a health check. The API requires a bearer token on non-loopback binds and can run behind a managed HTTPS ingress. |
| Robotic process automation | The worker monitors a drop folder, scores new submissions, and writes a routing receipt for each. The receipt can be consumed by a review process. Identical submissions with the same filename produce one receipt even when workers overlap. |
| Unix/Linux programming | The POSIX shell launcher uses `exec` for signal handling and sets a restrictive `umask`. The CLI supports Unix-style exit codes, and the worker publishes receipts atomically on a filesystem that supports hard links. |

## Message format

Send a UTF-8 JSON object with string fields `from`, `replyTo`, `subject`, and `body`. Supply at least one nonblank `subject` or `body`. The request or input file may be up to 64 KiB. The sender fields accept bare addresses or display names with brackets.

```json
{
  "from": "Team <office@amber.example>",
  "subject": "Agenda for Thursday",
  "body": "The agenda is at https://office.amber.example/agenda."
}
```

The scanner looks for explicit HTTP(S) URLs throughout the subject and body. Supply decoded email text and sender headers. HTML, if supplied, is scanned as literal text, so links written with HTML character references may be missed. The prototype does not ingest raw MIME, inspect attachments or QR codes, unfold encoded headers, verify SPF/DKIM/DMARC, visit destinations, or expand short links. Its language features are English.

## Use the API

In one terminal run `npm start`. In a second terminal run the following commands. On Windows PowerShell use `curl.exe` if `curl` is aliased.

```sh
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/scan -H "Content-Type: application/json" --data-binary "@examples/phishing.json"
```

`GET /health` returns the service status. `POST /scan` accepts uncompressed JSON and returns the verdict or a structured input error. Set `PORT` to change the default port, and `MODEL_PATH` to use a different trained model. `PHISH_TOKEN` enables bearer authentication for scans, and `HOST` controls the bind address. Without a token, the service accepts only loopback Host headers such as `127.0.0.1:8080` or `localhost:8080`.

## Automate triage on Unix/Linux

```sh
mkdir -p queue/inbox
cp examples/phishing.json queue/inbox/.sample.tmp
mv queue/inbox/.sample.tmp queue/inbox/sample.json
node src/cli.js worker queue/inbox queue/results
ls queue/results
sh scripts/run-worker.sh queue/inbox queue/results
```

The first worker command handles a single pass. The shell launcher watches for new work every two seconds. Publish immutable, uniquely named `.json` files by staging and renaming them in the same directory. Limit write access to the input producers and worker. Each receipt has a source filename, a status, and a route. Valid inputs include the scan result. Malformed inputs use the `input-error` route.

The worker keeps source files for review. Use opaque input filenames if a downstream system will share receipts, and periodically archive old input files to keep polling bounded. Use a new results directory to reprocess files after a detector or model update. The receipt key for valid-size files derives from their source filename and content. Oversized files use filename, size, and modified time. Symbolic links are skipped. Regular input files that are unreadable, change mid-read, or have additional hard links are counted as `unreadable` and retried on later passes. Use a results filesystem that supports hard links, such as a local ext4 filesystem or NTFS. Keep the results directory writable only by the worker.

## Run in a container

```sh
docker build -t phishguard .
export PHISH_TOKEN="$(node -p "require('node:crypto').randomBytes(24).toString('hex')")"
docker run --rm --read-only -e PHISH_TOKEN -p 127.0.0.1:8080:8080 phishguard
```

From a terminal with the token available, send `Authorization: Bearer $PHISH_TOKEN` with the scan request. For a cloud container service, configure port 8080, use `/health` for the HTTP health probe, inject `PHISH_TOKEN` from the provider's secret store, and terminate HTTPS at the ingress. The API stores the model in the image and does not persist input. Run the folder worker separately with persistent inbox and results storage if needed.

## Retrain and evaluate

Each JSONL line contains `{"label":1,"message":{...}}` for a phishing example or label `0` for a legitimate example. Supply separate training and evaluation sets with both classes represented. To train a custom model, substitute your dataset paths in the first command. Set `MODEL_PATH` to the generated model path to load it for later commands.

```sh
node src/cli.js train data/demo-train.jsonl data/new-model.json data/demo-holdout.jsonl
node src/cli.js evaluate data/demo-holdout.jsonl
```

The packaged model was trained on 44 synthetic messages. On the separate 14-message synthetic holdout it produced these counts.

| Labeled class | Low risk | Review | Phishing |
| --- | ---: | ---: | ---: |
| Phishing | 1 | 2 | 4 |
| Legitimate | 5 | 0 | 2 |

The phishing verdict had **66.7% precision** and **57.1% recall**. Counting referrals to review as catches reached **85.7% recall**. These are demonstration results. Before using scores to take action on real email, train and validate with representative labeled messages and select thresholds based on the cost of false positives and missed phishing.

## Project files

- `src/detector.js` and `src/training.js` contain URL recognition, feature extraction, scoring, and model training.
- `src/cli.js`, `src/service.js`, and `src/worker.js` provide the three entry points.
- `data/` contains synthetic data and the bundled model. `examples/` covers the three verdicts.
- `scripts/run-worker.sh` is the Unix launcher. `Dockerfile` packages the API. `test/` covers the scanner, training, API, and concurrent worker processing.

The Git ignore rules cover the default `queue/`, local `.env` files, and the `data/new-model.json` generated by the retraining example. If you train several local models, put them in `models/` and set `MODEL_PATH` to the one you want to use. The bundled model and synthetic datasets can be committed with the source.


#!/bin/sh
set -eu
umask 077
project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
inbox=${1:-"$project_dir/queue/inbox"}
results=${2:-"$project_dir/queue/results"}
exec node "$project_dir/src/cli.js" worker "$inbox" "$results" --watch


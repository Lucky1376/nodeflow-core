#!/bin/bash
set -euo pipefail
exec bash "$(dirname "$0")/install-node.sh" --update "$@"

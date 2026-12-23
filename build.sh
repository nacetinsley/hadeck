#!/bin/sh
# Builds release programs into dist/ using Docker. Usage: ./build.sh VERSION
set -e
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/src" -v hadeck-go:/go -v hadeck-cache:/root/.cache -w /src golang:1.26-alpine sh package.sh "${1:?usage: ./build.sh VERSION}"

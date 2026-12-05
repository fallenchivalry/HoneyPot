#!/usr/bin/env bash
# Configure, build (warnings as errors) and run every test. Run before every merge.
#   scripts/check.sh                      all splits
#   scripts/check.sh -DHP_BUILD_B=OFF -DHP_BUILD_C=OFF     only Split A (+ common)
#   BUILD_DIR=build-clang CXX=clang++ scripts/check.sh      another compiler
#   scripts/check.sh -DHP_SANITIZE=ON                       address + UB sanitizers
set -euo pipefail
cd "$(dirname "$0")/.."
BUILD_DIR="${BUILD_DIR:-build}"
cmake -S . -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-Debug}" -DHP_WERROR=ON "$@"
cmake --build "$BUILD_DIR" -j
(cd "$BUILD_DIR" && ctest --output-on-failure)
echo "CHECK OK"

#!/bin/bash
set -e

BUILD_DIR="build"
BUILD_TYPE="${1:-Release}"

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

cmake .. -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
    -Dsimdutf_DIR="$HOME/linuxProjects/simdutf/build"
cmake --build . -j$(nproc)

echo ""
echo "Build complete. Binary: $BUILD_DIR/benchmark"

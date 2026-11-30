#!/bin/sh
# Assembles and links each fixture with the runner's GNU assembler and linker.
# usage: sh test/cpu_floor/build_fixtures.sh OUTPUT_DIRECTORY
set -eu
source_directory=$(dirname "$0")
output_directory=$1
mkdir -p "$output_directory"
for source in "$source_directory"/*.s; do
  name=$(basename "$source" .s)
  as --64 -o "$output_directory/$name.o" "$source"
  ld -e main -o "$output_directory/$name" "$output_directory/$name.o"
done

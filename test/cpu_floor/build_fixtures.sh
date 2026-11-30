#!/bin/sh
# Assembles and links each fixture for this machine with the runner's GNU assembler and
# linker: test/cpu_floor/*.s on x86_64, test/cpu_floor/arm64/*.s on aarch64.
# usage: sh test/cpu_floor/build_fixtures.sh OUTPUT_DIRECTORY
set -eu
source_directory=$(dirname "$0")
output_directory=$1
mkdir -p "$output_directory"
case $(uname -m) in
  x86_64) list_of_sources="$source_directory"/*.s; as_flags=--64 ;;
  aarch64) list_of_sources="$source_directory"/arm64/*.s; as_flags= ;;
  *) echo "no fixtures for $(uname -m)" >&2; exit 1 ;;
esac
for source in $list_of_sources; do
  name=$(basename "$source" .s)
  as $as_flags -o "$output_directory/$name.o" "$source"
  ld -e main -o "$output_directory/$name" "$output_directory/$name.o"
done

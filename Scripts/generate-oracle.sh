#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
directory=$(mktemp -d)
trap 'rm -rf "$directory"' EXIT
javac -encoding UTF-8 -d "$directory" Reference/*.java Tools/Oracle.java
java -Dfile.encoding=UTF-8 -cp "$directory" com.rayfinder.java.Oracle

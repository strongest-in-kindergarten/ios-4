#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
javac -encoding UTF-8 -d "$classes" Reference/*.java
java -Dfile.encoding=UTF-8 -cp "$classes" com.rayfinder.java.CoreTest

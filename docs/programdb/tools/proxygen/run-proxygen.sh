#!/usr/bin/env bash
# proxygen 启动包装：只做 JAVA 解析与参数透传，不做任何参数翻译。
#
#   docs/programdb/tools/proxygen/run-proxygen.sh --check --manifest ... --plan ... \
#       --type-map ... --out docs/programdb/tools/proxygen/fixture/generated/java
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
exec "$JAVA" "$HERE/ProxyGen.java" "$@"

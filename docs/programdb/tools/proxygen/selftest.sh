#!/usr/bin/env bash
# proxygen M0 自检：确定性、失败关闭、清单/生成物可复现。
#
# 用法：docs/programdb/tools/proxygen/selftest.sh
# 依赖：JDK 25（JAVA_HOME 或 PATH 中的 java/javac；需要 java.lang.classfile）
# 退出码：0 全部 PASS；1 有 FAIL；2 环境不满足
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
FIXTURE="$HERE/fixture"
MANIFEST="$FIXTURE/manifest.json"
PLAN="$FIXTURE/plan.json"
TYPEMAP="$FIXTURE/type-map.json"
GENERATED="$FIXTURE/generated/java"
WORK="$(mktemp -d)"
PASS=0
FAIL=0

cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

say() { printf '%s\n' "$*"; }
pass() { PASS=$((PASS + 1)); say "PASS  $*"; }
fail() { FAIL=$((FAIL + 1)); say "FAIL  $*"; }

if ! command -v "$JAVA" >/dev/null 2>&1; then
	say "SKIP  no java found (set JAVA_HOME)"; exit 2
fi
if ! command -v "$JAVAC" >/dev/null 2>&1; then
	say "SKIP  no javac found (set JAVA_HOME)"; exit 2
fi
say "proxygen selftest: $( "$JAVA" -version 2>&1 | head -1 )"

# ---------------------------------------------------------------- 编译 fixture

compile_fixture() {
	local out="$1"
	mkdir -p "$out"
	# shellcheck disable=SC2046
	"$JAVAC" -parameters -nowarn -d "$out" $(find "$FIXTURE/src" "$FIXTURE/baseline" -name '*.java' | sort) \
		|| return 1
}

if ! compile_fixture "$WORK/classes"; then
	say "FAIL  fixture does not compile"; exit 1
fi
pass "fixture compiles (src + baseline)"

# ---------------------------------------------------------------- 清单

expect_exit() {
	local want="$1" code="$2" label="$3" pattern="$4"
	local out="$WORK/last.log"
	if [ "$code" -ne "$want" ]; then
		say "      exit=$code want=$want"
		sed -n '1,6p' "$out" | sed 's/^/      /'
		fail "$label"
		return 1
	fi
	if [ -n "$pattern" ] && ! grep -q "$pattern" "$out"; then
		say "      missing '$pattern' in output"
		sed -n '1,6p' "$out" | sed 's/^/      /'
		fail "$label"
		return 1
	fi
	pass "$label"
	return 0
}

"$JAVA" "$HERE/ProxyGen.java" --emit-manifest --classes "$WORK/classes" \
	--include 'proxygen.fixture.v1.**' --api-set s1-fixture --frozen-at m0-fixture \
	--out "$WORK/manifest-a.json" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "emit-manifest exits 0" 'sha256='

"$JAVA" "$HERE/ProxyGen.java" --emit-manifest --classes "$WORK/classes" \
	--include 'proxygen.fixture.v1.**' --api-set s1-fixture --frozen-at m0-fixture \
	--out "$WORK/manifest-b.json" >"$WORK/last.log" 2>&1
if cmp -s "$WORK/manifest-a.json" "$WORK/manifest-b.json"; then
	pass "two --emit-manifest runs are byte identical"
else
	fail "two --emit-manifest runs differ"
fi
if cmp -s "$WORK/manifest-a.json" "$MANIFEST"; then
	pass "committed manifest is reproducible"
else
	fail "committed manifest differs from a fresh run"
fi

# 换 locale/timezone/文件遍历顺序（反向拷贝目录）后仍须逐字节相同
mkdir -p "$WORK/reordered"
( cd "$WORK/classes" && find . -name '*.class' | sort -r | while read -r f; do
	mkdir -p "$WORK/reordered/$(dirname "$f")"; cp "$f" "$WORK/reordered/$f"; done )
"$JAVA" -Duser.language=tr -Duser.country=TR -Duser.timezone=UTC "$HERE/ProxyGen.java" \
	--emit-manifest --classes "$WORK/reordered" --include 'proxygen.fixture.v1.**' \
	--api-set s1-fixture --frozen-at m0-fixture --out "$WORK/manifest-c.json" \
	>"$WORK/last.log" 2>&1
if cmp -s "$WORK/manifest-a.json" "$WORK/manifest-c.json"; then
	pass "manifest is independent of locale/timezone/traversal order"
else
	fail "manifest depends on locale/timezone/traversal order"
fi

# 第三组 locale/timezone（R5 要求三种）
"$JAVA" -Duser.language=de -Duser.country=DE -Duser.timezone=America/New_York "$HERE/ProxyGen.java" \
	--emit-manifest --classes "$WORK/classes" --include 'proxygen.fixture.v1.**' \
	--api-set s1-fixture --frozen-at m0-fixture --out "$WORK/manifest-d.json" \
	>"$WORK/last.log" 2>&1
if cmp -s "$WORK/manifest-a.json" "$WORK/manifest-d.json"; then
	pass "manifest is identical under a third locale/timezone"
else
	fail "manifest differs under a third locale/timezone"
fi

# 清单里不得出现绝对路径、时间戳
if grep -qE '/workspace|/tmp/|'"$REPO"'|20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]' "$MANIFEST"; then
	fail "manifest contains an absolute path or a timestamp"
else
	pass "manifest has no absolute path and no timestamp"
fi

# ---------------------------------------------------------------- 校验

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$MANIFEST" \
	--classes "$WORK/classes" --include 'proxygen.fixture.v1.**' >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "verify-classes: bytecode == manifest" 'drift=0'

# 漂移红测：给 baseline 的一个方法加参数
mkdir -p "$WORK/drift"
cp -r "$FIXTURE/src/." "$WORK/drift/"
mkdir -p "$WORK/drift/proxygen/fixture/v1"
cp "$FIXTURE/baseline/proxygen/fixture/v1/SampleApiImpl.java" \
	"$WORK/drift/proxygen/fixture/v1/SampleApiImpl.java"
sed -i 's|public static final String TAG = "sample";|public static final String TAG = "sample";\n\n\tpublic long extra(int a) {\n\t\treturn a;\n\t}|' \
	"$WORK/drift/proxygen/fixture/v1/SampleApiImpl.java"
rm -rf "$WORK/driftclasses"
mkdir -p "$WORK/driftclasses"
if "$JAVAC" -parameters -nowarn -d "$WORK/driftclasses" \
	$(find "$WORK/drift" -name '*.java' | sort) >"$WORK/javac.log" 2>&1; then
	"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$MANIFEST" \
		--classes "$WORK/driftclasses" --include 'proxygen.fixture.v1.**' >"$WORK/last.log" 2>&1
	expect_exit 1 "$?" "E_SIGNATURE_DRIFT on an added member" 'E_SIGNATURE_DRIFT'
else
	fail "drift fixture does not compile"
fi

# 已批 delta：同一次漂移，登记后必须放行（基线 + 已批 delta 口径）
cat >"$WORK/delta.json" <<'JSON'
{
  "format": "ghidra.proxy.delta/1",
  "apiDelta": {
    "entries": [
      {
        "class": "proxygen.fixture.v1.SampleApiImpl",
        "member": "extra",
        "kind": "method",
        "visibility": "public",
        "origin": "added-member",
        "disposition": "demote",
        "owner": "selftest",
        "terminal": "selftest",
        "removal": "selftest",
        "stale": false
      }
    ]
  }
}
JSON
"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$MANIFEST" \
	--classes "$WORK/driftclasses" --include 'proxygen.fixture.v1.**' \
	--delta "$WORK/delta.json" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "verify-classes passes with an approved delta" 'approvedMembers=1'

# 过期 delta：登记了字节码里不存在的成员 → E_DELTA_STALE
sed 's/"member": "extra"/"member": "neverDeclared"/' "$WORK/delta.json" >"$WORK/delta-stale.json"
"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$MANIFEST" \
	--classes "$WORK/driftclasses" --include 'proxygen.fixture.v1.**' \
	--delta "$WORK/delta-stale.json" >"$WORK/last.log" 2>&1
expect_exit 1 "$?" "E_DELTA_STALE for an approved member absent from bytecode" 'E_DELTA_STALE'

# delta 只对字节码校验有效
"$JAVA" "$HERE/ProxyGen.java" --emit-manifest --classes "$WORK/classes" \
	--delta "$WORK/delta.json" --out "$WORK/should-not-exist.json" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_USAGE for --delta outside --verify-classes" 'E_USAGE'

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$MANIFEST" \
	--classes "$WORK/classes" --source-kind abi >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_NOT_IMPLEMENTED for --source-kind abi" 'E_NOT_IMPLEMENTED'

# E_JDK_MISMATCH 需要一个"hash 自洽但 jdk 不符"的清单，只能由另一个 JDK 生成；本沙箱只有 25，
# 因此按 SKIP 记录（该检查在每种模式的 checkJdk() 里都会先于其它判断执行）。
say "SKIP  E_JDK_MISMATCH needs a second JDK to forge a self-consistent manifest"


# hash 自洽：改一个字节即失败（这里改 source.apiSet）
sed 's/"apiSet": "s1-fixture"/"apiSet": "s1-fixture-tampered"/' "$MANIFEST" \
	>"$WORK/manifest-tampered.json"
"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/manifest-tampered.json" \
	--classes "$WORK/classes" >"$WORK/last.log" 2>&1
expect_exit 1 "$?" "E_MANIFEST_HASH on a hand-edited manifest" 'E_MANIFEST_HASH'

sed 's#"format": "ghidra.proxy.manifest/1"#"format": "ghidra.proxy.manifest/2"#' "$MANIFEST" \
	>"$WORK/manifest-v2.json"
"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/manifest-v2.json" \
	--classes "$WORK/classes" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_MANIFEST_VERSION on an unknown format" 'E_MANIFEST_VERSION'

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/nope.json" \
	--classes "$WORK/classes" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_MANIFEST_MISSING on a missing manifest" 'E_MANIFEST_MISSING'

# ---------------------------------------------------------------- 生成

"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$MANIFEST" --plan "$PLAN" \
	--type-map "$TYPEMAP" --out "$WORK/gen-a" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "emit exits 0" 'files='

"$JAVA" -Duser.language=ja -Duser.country=JP -Duser.timezone=Asia/Tokyo \
	"$HERE/ProxyGen.java" --emit --manifest "$MANIFEST" --plan "$PLAN" \
	--type-map "$TYPEMAP" --out "$WORK/gen-b" >"$WORK/last.log" 2>&1
if diff -r "$WORK/gen-a" "$WORK/gen-b" >/dev/null 2>&1; then
	pass "two --emit runs are byte identical"
else
	fail "two --emit runs differ"
fi
if diff -r "$WORK/gen-a" "$GENERATED" >/dev/null 2>&1; then
	pass "committed generation is reproducible"
else
	fail "committed generation differs from a fresh run"
fi

"$JAVA" "$HERE/ProxyGen.java" --check --manifest "$MANIFEST" --plan "$PLAN" \
	--type-map "$TYPEMAP" --out "$GENERATED" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "--check passes on the committed generation" 'determinism=identical'

# 六元组：manifest/plan/type-map/templates/generator/jdk 六项都在头注释里
SHELLGEN="$GENERATED/proxygen/fixture/v1/SampleApiImpl.java"
if grep -qE 'six-tuple: manifest=[0-9a-f]{64} plan=[0-9a-f]{64} type-map=[0-9a-f]{64} templates=[0-9a-f]{64} generator=proxygen/1\.0\.0 jdk=25' "$SHELLGEN"; then
	pass "generated file carries the six-tuple header"
else
	fail "generated file is missing the six-tuple header"
fi
if grep -qE 'if |for |while |switch |\? .* : ' "$SHELLGEN"; then
	fail "generated file contains a semantic branch or loop"
else
	pass "generated file has no branch/loop (thin shell)"
fi
if grep -qE '/workspace|/tmp/|20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]' "$SHELLGEN"; then
	fail "generated file contains an absolute path or a timestamp"
else
	pass "generated file has no absolute path and no timestamp"
fi

# 生成物必须能编译，且 declared 面与清单一致（classpath 只要 fixture/src，不含 baseline 的同名类）
mkdir -p "$WORK/srcurities"
"$JAVAC" -parameters -nowarn -d "$WORK/srcurities" \
	$(find "$FIXTURE/src" -name '*.java' | sort) >"$WORK/javac.log" 2>&1
if "$JAVAC" -parameters -nowarn -d "$WORK/genclasses" -cp "$WORK/srcurities" \
	"$WORK/gen-a/proxygen/fixture/v1/SampleApiImpl.java" >"$WORK/javac.log" 2>&1; then
	pass "generated shell compiles"
else
	fail "generated shell does not compile"
	sed -n '1,10p' "$WORK/javac.log" | sed 's/^/      /'
fi

# 手改生成物 → E_GENERATED_DRIFT
cp -r "$GENERATED" "$WORK/tampered"
sed -i 's/public long total;/public long total = 1;/' \
	"$WORK/tampered/proxygen/fixture/v1/SampleApiImpl.java"
"$JAVA" "$HERE/ProxyGen.java" --check --manifest "$MANIFEST" --plan "$PLAN" \
	--type-map "$TYPEMAP" --out "$WORK/tampered" >"$WORK/last.log" 2>&1
expect_exit 1 "$?" "E_GENERATED_DRIFT on a hand-edited shell" 'E_GENERATED_DRIFT'

# 孤儿生成物 → E_GENERATED_DRIFT
cp -r "$GENERATED" "$WORK/orphan"
printf '// orphan\n' >"$WORK/orphan/proxygen/fixture/v1/Orphan.java"
"$JAVA" "$HERE/ProxyGen.java" --check --manifest "$MANIFEST" --plan "$PLAN" \
	--type-map "$TYPEMAP" --out "$WORK/orphan" >"$WORK/last.log" 2>&1
expect_exit 1 "$?" "E_GENERATED_DRIFT on an orphan generated file" 'E_GENERATED_DRIFT'

# 类型表缺项 → E_TYPE_UNMAPPED
grep -v '"Ljava/util/List;"' "$TYPEMAP" >"$WORK/typemap-missing.json"
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$MANIFEST" --plan "$PLAN" \
	--type-map "$WORK/typemap-missing.json" --out "$WORK/gen-c" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_TYPE_UNMAPPED on a missing type-map entry" 'E_TYPE_UNMAPPED'

# 计划缺路由 → E_PLAN_INCOMPLETE
python3 - "$PLAN" "$WORK/plan-missing.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p['members'] = [m for m in p['members'] if m['method'] != 'values']
json.dump(p, open(sys.argv[2], 'w'), indent=2)
PY
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$MANIFEST" --plan "$WORK/plan-missing.json" \
	--type-map "$TYPEMAP" --out "$WORK/gen-d" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_PLAN_INCOMPLETE on a missing route" 'E_PLAN_INCOMPLETE'

# 计划孤儿路由 → E_PLAN_INCOMPLETE
python3 - "$PLAN" "$WORK/plan-stale.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p['members'].append({"class": "proxygen.fixture.v1.SampleApiImpl", "method": "gone",
                     "descriptor": "()V", "route": "unsupported"})
json.dump(p, open(sys.argv[2], 'w'), indent=2)
PY
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$MANIFEST" --plan "$WORK/plan-stale.json" \
	--type-map "$TYPEMAP" --out "$WORK/gen-e" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_PLAN_INCOMPLETE on a stale route" 'E_PLAN_INCOMPLETE'

# 未实现的后端 → E_BACKEND_UNAVAILABLE
python3 - "$PLAN" "$WORK/plan-rust.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
for c in p['classes']:
    if c.get('mode') == 'proxy':
        c['backends'] = ['rust']
json.dump(p, open(sys.argv[2], 'w'), indent=2)
PY
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$MANIFEST" --plan "$WORK/plan-rust.json" \
	--type-map "$TYPEMAP" --out "$WORK/gen-f" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "E_BACKEND_UNAVAILABLE for the unimplemented rust backend" \
	'E_BACKEND_UNAVAILABLE'

# ---------------------------------------------------------------- Mode B：包构造器 / super 投影 / base 门禁

MODEB="$HERE/selftest/modeb"
MB_PLAN="$MODEB/plan.json"
MB_TYPEMAP="$MODEB/type-map.json"

mkdir -p "$WORK/mb-classes"
if "$JAVAC" -parameters -nowarn -d "$WORK/mb-classes" \
	$(find "$MODEB/src" "$MODEB/baseline" -name '*.java' | sort) >"$WORK/javac.log" 2>&1; then
	pass "modeb fixture compiles (src + baseline)"
else
	fail "modeb fixture does not compile"
	sed -n '1,10p' "$WORK/javac.log" | sed 's/^/      /'
fi

"$JAVA" "$HERE/ProxyGen.java" --emit-manifest --classes "$WORK/mb-classes" \
	--include 'p.**' --api-set s1-modeb --frozen-at m2-selftest \
	--out "$WORK/mb-manifest.json" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "modeb: emit-manifest exits 0" 'sha256='

# 包构造器需要 --classes 才能核对字节码；计划里也给了 public 构造器的 wire 路由
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$WORK/mb-manifest.json" \
	--plan "$MB_PLAN" --type-map "$MB_TYPEMAP" --classes "$WORK/mb-classes" \
	--include 'p.**' --out "$WORK/mb-gen" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "modeb: emit with a package constructor exits 0" 'files=1'

if grep -q $'\tModeBImpl(java.lang.String tag) {' "$WORK/mb-gen/p/ModeBImpl.java" &&
	grep -q 'super(tag);' "$WORK/mb-gen/p/ModeBImpl.java"; then
	pass "modeb: package constructor is emitted without a visibility modifier"
else
	fail "modeb: package constructor is missing or widened"
	sed -n '1,40p' "$WORK/mb-gen/p/ModeBImpl.java" | sed 's/^/      /'
fi
if grep -qE 'public (p\.)?ModeBImpl\(java\.lang\.String' "$WORK/mb-gen/p/ModeBImpl.java"; then
	fail "modeb: package constructor was widened to public"
else
	pass "modeb: package constructor stays package-visible"
fi

mkdir -p "$WORK/mb-genclasses"
if "$JAVAC" -parameters -nowarn -d "$WORK/mb-genclasses" -cp "$WORK/mb-classes" \
	"$WORK/mb-gen/p/ModeBImpl.java" >"$WORK/javac.log" 2>&1; then
	pass "modeb: generated shell compiles against the package base"
else
	fail "modeb: generated shell does not compile"
	sed -n '1,10p' "$WORK/javac.log" | sed 's/^/      /'
fi

# 静态面成员：helper 调用不带 handle；Base 的静态体是 wire 的唯一落点
if grep -q 'public static long total() {' "$WORK/mb-gen/p/ModeBImpl.java" &&
	grep -q 'return p.ModeBWire.total();' "$WORK/mb-gen/p/ModeBImpl.java"; then
	pass "modeb: static member wires without a handle"
else
	fail "modeb: static member is missing or carries a handle"
	sed -n '/total/,+3p' "$WORK/mb-gen/p/ModeBImpl.java" | sed 's/^/      /'
fi
if grep -q 'p.ModeBWire.total(handle' "$WORK/mb-gen/p/ModeBImpl.java"; then
	fail "modeb: static member was wired with a handle"
else
	pass "modeb: static member never passes the handle"
fi

# 负例：静态面成员没有路由 → 计划不完整（失败关闭）
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$WORK/mb-manifest.json" \
	--plan "$MODEB/plan-missing-static.json" --type-map "$MB_TYPEMAP" \
	--classes "$WORK/mb-classes" --include 'p.**' --out "$WORK/mb-gen-missing" \
	>"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: a static member without a route fails closed" \
	'no route for p.ModeBImpl#total()J'

# 正例：manifest 声明的 public 构造器也可以用 delegate（显式 super(参数)，保留调用点）
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$WORK/mb-manifest.json" \
	--plan "$MODEB/plan-public-delegate.json" --type-map "$MB_TYPEMAP" \
	--classes "$WORK/mb-classes" --include 'p.**' --out "$WORK/mb-gen-delegate" \
	>"$WORK/last.log" 2>&1
expect_exit 0 "$?" "modeb: a manifest public constructor may delegate" 'files=1'
if grep -q 'public ModeBImpl(long handle) {' "$WORK/mb-gen-delegate/p/ModeBImpl.java" &&
	grep -q 'super(handle);' "$WORK/mb-gen-delegate/p/ModeBImpl.java"; then
	pass "modeb: delegate constructor keeps its parameters and calls super"
else
	fail "modeb: delegate constructor body is wrong"
fi

# 包成员：壳声明、Base 转交（C10 类测试钩子的 Mode B 形态）
if grep -q $'\tstatic void hook(boolean arg0) {' "$WORK/mb-gen/p/ModeBImpl.java" &&
	grep -q 'p.ModeBBase.hookBody(arg0);' "$WORK/mb-gen/p/ModeBImpl.java"; then
	pass "modeb: package member is declared on the shell and forwards to the base body"
else
	fail "modeb: package member declaration/forwarding is missing"
	sed -n '/hook/,+3p' "$WORK/mb-gen/p/ModeBImpl.java" | sed 's/^/      /'
fi
if grep -qE '(public|protected|private) static void hook' "$WORK/mb-gen/p/ModeBImpl.java"; then
	fail "modeb: package member was widened"
else
	pass "modeb: package member stays package-visible"
fi
if grep -q '"hook"' "$WORK/mb-manifest.json"; then
	fail "modeb: package member leaked into the manifest"
else
	pass "modeb: package member is not in the manifest"
fi
for i in 1 2; do
	"$JAVA" "$HERE/ProxyGen.java" --check --manifest "$WORK/mb-manifest.json" \
		--plan "$MB_PLAN" --type-map "$MB_TYPEMAP" --classes "$WORK/mb-classes" \
		--include 'p.**' --out "$WORK/mb-gen" >"$WORK/last.log" 2>&1
	expect_exit 0 "$?" "modeb: --check is deterministic with a package member (run $i)" \
		'determinism=identical'
done

# 负例：包成员与清单成员重名 → 失败关闭
python3 - "$MB_PLAN" "$WORK/plan-pkg-dup.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p['packageMembers'] = [{"class": "p.ModeBImpl", "name": "total", "descriptor": "()J",
                        "static": True}]
json.dump(p, open(sys.argv[2], 'w'), indent=2)
PY
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$WORK/mb-manifest.json" \
	--plan "$WORK/plan-pkg-dup.json" --type-map "$MB_TYPEMAP" \
	--classes "$WORK/mb-classes" --include 'p.**' --out "$WORK/mb-gen-dup" \
	>"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: a package member that duplicates a manifest member fails closed" \
	'already a manifest member'

# 负例：Base 没有对应的 *Body → 失败关闭
python3 - "$MB_PLAN" "$WORK/plan-pkg-missing.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p['packageMembers'] = [{"class": "p.ModeBImpl", "name": "missingHook",
                        "descriptor": "(Z)V", "static": True}]
json.dump(p, open(sys.argv[2], 'w'), indent=2)
PY
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$WORK/mb-manifest.json" \
	--plan "$WORK/plan-pkg-missing.json" --type-map "$MB_TYPEMAP" \
	--classes "$WORK/mb-classes" --include 'p.**' --out "$WORK/mb-gen-missing-body" \
	>"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: a package member without a base body fails closed" \
	'has no missingHookBody'

# 负例：静态标志不一致 → 失败关闭
python3 - "$MB_PLAN" "$WORK/plan-pkg-static.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p['packageMembers'] = [{"class": "p.ModeBImpl", "name": "hook", "descriptor": "(Z)V",
                        "static": False}]
json.dump(p, open(sys.argv[2], 'w'), indent=2)
PY
"$JAVA" "$HERE/ProxyGen.java" --emit --manifest "$WORK/mb-manifest.json" \
	--plan "$WORK/plan-pkg-static.json" --type-map "$MB_TYPEMAP" \
	--classes "$WORK/mb-classes" --include 'p.**' --out "$WORK/mb-gen-static" \
	>"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: a package member with the wrong static flag fails closed" \
	'static flag does not match'

# 用生成的壳替换存量实现，其余类保持不变
make_modeb_verify() {
	local classes="$1" shell="$2" out="$3"
	rm -rf "$out"
	mkdir -p "$out"
	( cd "$classes" && find . -name '*.class' ! -path './p/ModeBImpl.class' \
		-exec cp --parents {} "$out" \; )
	( cd "$shell" && find . -name 'ModeBImpl.class' -exec cp --parents {} "$out" \; )
}

make_modeb_verify "$WORK/mb-classes" "$WORK/mb-genclasses" "$WORK/mb-verify"

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' \
	--plan "$MB_PLAN" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "modeb: verify-classes with --plan projects the super and passes" 'drift=0'

# 负例：不给 --plan，唯一的差异只能是类级 super，成员逐字一致
"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' >"$WORK/last.log" 2>&1
expect_exit 1 "$?" "modeb: without --plan the same bytecode drifts on the super" \
	'class differs: p.ModeBImpl'
if grep -q 'member differs' "$WORK/last.log"; then
	fail "modeb: the no-plan drift is not super-only"
else
	pass "modeb: the no-plan drift has no member-level difference"
fi

# 计划变体：权限放宽 / 描述符不存在 / delegate 改成 wire / base 写错 / conform 不投影
python3 - "$MB_PLAN" "$WORK" <<'PY'
import copy
import json
import sys

plan_path, work = sys.argv[1], sys.argv[2]
base = json.load(open(plan_path))

def dump(name, plan):
    with open(work + '/' + name, 'w', encoding='utf-8') as f:
        json.dump(plan, f, indent=2, ensure_ascii=False)
        f.write('\n')

def target(plan):
    return [c for c in plan['classes'] if c['fqn'] == 'p.ModeBImpl'][0]

p = copy.deepcopy(base)
target(p)['base'] = 'p.ModeBAltBase'
p.pop('packageMembers', None)
dump('mb-plan-wrong-base.json', p)

p = copy.deepcopy(base)
p['classes'].append({'fqn': 'p.ModeBApi', 'mode': 'conform', 'base': 'p.ModeBBase'})
dump('mb-plan-conform.json', p)

p = copy.deepcopy(base)
for ctor in target(p)['constructors']:
    if ctor['access'] == 'package':
        ctor['access'] = 'public'
dump('mb-plan-widen.json', p)

p = copy.deepcopy(base)
for ctor in target(p)['constructors']:
    if ctor['route'] == 'delegate':
        ctor['descriptor'] = '(I)V'
dump('mb-plan-baddesc.json', p)

p = copy.deepcopy(base)
for ctor in target(p)['constructors']:
    if ctor['route'] == 'delegate':
        ctor['route'] = 'wire'
dump('mb-plan-wire.json', p)
PY

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' \
	--plan "$WORK/mb-plan-wrong-base.json" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
expect_exit 1 "$?" "modeb: a wrong base shows up as super drift" 'E_SIGNATURE_DRIFT'

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' \
	--plan "$WORK/mb-plan-conform.json" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
expect_exit 0 "$?" "modeb: a conform class with a base is not projected" 'drift=0'

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' \
	--plan "$WORK/mb-plan-widen.json" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: widening a package constructor is rejected" 'E_PLAN_INCOMPLETE'

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' \
	--plan "$WORK/mb-plan-baddesc.json" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: a constructor descriptor absent from bytecode is rejected" \
	'E_PLAN_INCOMPLETE'

"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
	--classes "$WORK/mb-verify" --include 'p.**' \
	--plan "$WORK/mb-plan-wire.json" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
expect_exit 2 "$?" "modeb: a package constructor cannot use route wire" 'E_PLAN_INCOMPLETE'

# 负例：base 与壳声明了同名同描述符的成员（C1 回调环门禁）
mkdir -p "$WORK/mb-c1-src/p" "$WORK/mb-c1-classes" "$WORK/mb-c1-genclasses"
cp "$MODEB/src/p/ModeBApi.java" "$MODEB/src/p/ModeBWire.java" "$MODEB/baseline/p/ModeBImpl.java" \
	"$WORK/mb-c1-src/p/"
cat >"$WORK/mb-c1-src/p/ModeBBase.java" <<'JAVA'
package p;

class ModeBBase {

	final long handle;

	ModeBBase(long handle) {
		this.handle = handle;
	}

	ModeBBase(String tag) {
		this.handle = 0L;
	}

	long size() {
		return 0L;
	}

	static void hookBody(boolean on) {
	}
}
JAVA
if "$JAVAC" -parameters -nowarn -d "$WORK/mb-c1-classes" \
	$(find "$WORK/mb-c1-src" -name '*.java' | sort) >"$WORK/javac.log" 2>&1 &&
	"$JAVAC" -parameters -nowarn -d "$WORK/mb-c1-genclasses" -cp "$WORK/mb-c1-classes" \
		"$WORK/mb-gen/p/ModeBImpl.java" >"$WORK/javac.log" 2>&1; then
	make_modeb_verify "$WORK/mb-c1-classes" "$WORK/mb-c1-genclasses" "$WORK/mb-c1-verify"
	"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
		--classes "$WORK/mb-c1-verify" --include 'p.**' \
		--plan "$MB_PLAN" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
	expect_exit 1 "$?" "modeb: a base that re-declares a shell member is rejected" \
		'E_BASE_MEMBER_OVERLAP'
else
	fail "modeb C1 fixture does not compile"
	sed -n '1,10p' "$WORK/javac.log" | sed 's/^/      /'
fi

# 负例：base 变成 public（清单外 public 父类）
mkdir -p "$WORK/mb-pub-src/p" "$WORK/mb-pub-classes" "$WORK/mb-pub-genclasses"
cp "$MODEB/src/p/ModeBApi.java" "$MODEB/src/p/ModeBWire.java" "$MODEB/baseline/p/ModeBImpl.java" \
	"$WORK/mb-pub-src/p/"
cat >"$WORK/mb-pub-src/p/ModeBBase.java" <<'JAVA'
package p;

public class ModeBBase {

	final long handle;

	ModeBBase(long handle) {
		this.handle = handle;
	}

	ModeBBase(String tag) {
		this.handle = 0L;
	}

	static void hookBody(boolean on) {
	}
}
JAVA
if "$JAVAC" -parameters -nowarn -d "$WORK/mb-pub-classes" \
	$(find "$WORK/mb-pub-src" -name '*.java' | sort) >"$WORK/javac.log" 2>&1 &&
	"$JAVAC" -parameters -nowarn -d "$WORK/mb-pub-genclasses" -cp "$WORK/mb-pub-classes" \
		"$WORK/mb-gen/p/ModeBImpl.java" >"$WORK/javac.log" 2>&1; then
	make_modeb_verify "$WORK/mb-pub-classes" "$WORK/mb-pub-genclasses" "$WORK/mb-pub-verify"
	"$JAVA" "$HERE/ProxyGen.java" --verify-classes --manifest "$WORK/mb-manifest.json" \
		--classes "$WORK/mb-pub-verify" --include 'p.**' \
		--plan "$MB_PLAN" --type-map "$MB_TYPEMAP" >"$WORK/last.log" 2>&1
	expect_exit 1 "$?" "modeb: a public base outside the manifest is rejected" 'E_BASE_VISIBLE'
else
	fail "modeb public-base fixture does not compile"
	sed -n '1,10p' "$WORK/javac.log" | sed 's/^/      /'
fi

say ""
say "proxygen selftest: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1

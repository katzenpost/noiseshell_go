#!/bin/sh
# Run TLC on every model configuration under models/tla_plus.
#
# Usage: models/run-tlc.sh [path/to/tla2tools.jar] [filter]
#
# Each configuration X.cfg in models/tla_plus/<subsystem>/ checks the module
# whose name is the longest X prefix with a .tla beside it (AgentStore.cfg
# and AgentStoreExit.cfg both check AgentStore.tla).  Its first line says
# what TLC must report:
#
#   \* expect: ok                  no violation, no deadlock
#   \* expect: violation NAME      TLC reports NAME violated (a recorded
#                                  counterexample; see the README beside it)
#   \* expect: deadlock            TLC reports a deadlock
#
# Anything else, including a parse or evaluation error, fails the run.
set -u

here=$(cd "$(dirname "$0")" && pwd)
jar=${1:-${TLA2TOOLS_JAR:-$here/tla2tools.jar}}
filter=${2:-}
# A configuration that runs longer than this fails, with the progress TLC
# printed so far (it reports every minute).
limit=${TLC_TIMEOUT:-900}
out=${TLC_OUT:-$(mktemp -d)}
mkdir -p "$out"
fail=0
summary=""

for cfg in $(find "$here/tla_plus" -name '*.cfg' | sort); do
	case "$cfg" in *"$filter"*) ;; *) continue ;; esac
	dir=$(dirname "$cfg")
	name=$(basename "$cfg" .cfg)
	mod=""
	for tla in "$dir"/*.tla; do
		m=$(basename "$tla" .tla)
		case "$name" in "$m"*)
			if [ ${#m} -gt ${#mod} ]; then mod=$m; fi ;;
		esac
	done
	rel=${cfg#"$here"/}
	if [ -z "$mod" ]; then
		echo "FAIL $rel: no module for this configuration"
		fail=1
		continue
	fi
	expect=$(head -n 1 "$cfg" | sed -n 's/^\\\* expect: *//p')
	log="$out/$name.log"
	echo "=== $rel ($mod.tla), expect: $expect"
	start=$(date +%s)
	{ (cd "$dir" && timeout "$limit" java -XX:+UseParallelGC -cp "$jar" tlc2.TLC ${TLC_FLAGS:-} \
		-workers auto -cleanup -metadir "$out/states-$name" \
		-config "$name.cfg" "$mod.tla") 2>&1; echo $? >"$log.code"; } | tee "$log"
	code=$(cat "$log.code")
	secs=$(( $(date +%s) - start ))
	if [ "$code" = 124 ]; then
		echo "TIMEOUT after ${limit}s: shrink the configuration"
	fi
	states=$(grep -E 'distinct states found' "$log" | tail -n 1 | sed 's/^ *//')
	ok=0
	case "$expect" in
	ok)
		[ $code -eq 0 ] && ok=1 ;;
	deadlock)
		[ $code -eq 11 ] && ok=1 ;;
	"violation "*)
		what=${expect#violation }
		case $code in 12|13)
			grep -E "^Error: .*$what|^Error: Temporal properties were violated" "$log" >/dev/null && ok=1 ;;
		esac
		# A violated temporal property is reported without its name, so a
		# configuration expecting one must check that property alone.
		;;
	esac
	if [ $ok -eq 1 ]; then
		summary="$summary
PASS $rel (exit $code, ${secs}s) $states"
	else
		summary="$summary
FAIL $rel (exit $code, ${secs}s, expected: $expect) $states"
		fail=1
	fi
done

echo
echo "=== summary$summary"
exit $fail

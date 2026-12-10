#!/bin/sh
# Keep the models in step with the code they abstract.
#
# Usage: models/check-covers.sh BASE HEAD
#
# Each models/tla_plus/<subsystem>/covers lists the files (or directories,
# with a trailing /) its model abstracts. A change from BASE to HEAD that
# touches a covered path must also touch that model's directory, or say
# why not: a line
#
#     models: unchanged (<reason>)
#
# in the pull request description (passed in $PR_BODY) or in a commit
# message between BASE and HEAD. Otherwise this fails and names the models
# to review.
set -eu

base=$1
head=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
cd "$root"

changed=$(git diff --name-only "$base...$head")
waiver='^[[:space:]]*models: unchanged \(.+\)[[:space:]]*$'
waived=0
if printf '%s\n' "${PR_BODY:-}" | tr -d '\r' | grep -Eq "$waiver"; then
	waived=1
elif git log --format=%B "$base..$head" | grep -Eq "$waiver"; then
	waived=1
fi

stale=""
for covers in models/tla_plus/*/covers; do
	dir=$(dirname "$covers")
	hits=""
	for path in $(grep -Ev '^[[:space:]]*(#|checked-against:|$)' "$covers"); do
		for f in $changed; do
			case "$path" in
			*/) case "$f" in "$path"*) hits="$hits $f" ;; esac ;;
			*) [ "$f" = "$path" ] && hits="$hits $f" ;;
			esac
		done
	done
	[ -z "$hits" ] && continue
	if printf '%s\n' $changed | grep -q "^$dir/"; then
		echo "ok: $dir is updated alongside:$hits"
		continue
	fi
	stale="$stale
  $dir (covers:$hits)"
done

if [ -z "$stale" ]; then
	echo "No model is affected, or each affected one is updated."
	exit 0
fi
if [ $waived -eq 1 ]; then
	echo "These models cover changed code and are not updated, as the change says:$stale"
	exit 0
fi
cat <<MSG
These models abstract code this change touches, and are not updated:$stale

Review each: update the model (and its covers file's checked-against
line) if the concurrency it describes changed, or add a line

    models: unchanged (<reason>)

to the pull request description or a commit message.
MSG
exit 1

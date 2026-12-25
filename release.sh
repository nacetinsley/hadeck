#!/bin/sh
# Signs and publishes a version that GitHub built, or makes the key for that.
# Usage: ./release.sh key       once, to make a signing key
#        ./release.sh VERSION   after pushing the tag, when its draft is there
# Needs Docker, and GitHub's command line tool (gh), signed in. The private key
# stays on this computer: HADECK_SIGN_KEY, or .hadeck/signing.key at home.
set -e
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
real() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); } # Docker on Windows wants Windows paths
key="${HADECK_SIGN_KEY:-$HOME/.hadeck/signing.key}"
[ "$1" != key ] || mkdir -p "$(dirname "$key")"
name="$(basename "$key")"
image="golang:$(sed -n 's/^go //p' go.mod)-alpine" # exactly what GitHub builds with
run() { dir="$1"; shift; docker run --rm -v "$(real "$dir"):/src" -v hadeck-go:/go -v hadeck-cache:/root/.cache -w /src -e CGO_ENABLED=0 "$@"; }
withkey() { dir="$1"; shift; run "$dir" -v "$(real "$(dirname "$key")"):/keys" "$image" "$@"; }

if [ "$1" = key ]; then
  [ ! -e "$key" ] || { echo "There already is a key in $key"; exit 1; }
  pub="$(withkey . go run -buildvcs=false . signing-key "/keys/$name")"
  echo "$pub" >> signing.pub
  echo "The private key is in $key. Back it up somewhere safe and offline, and never share it."
  echo "Its public key was added to signing.pub. Commit that file:"
  echo "$pub"
  exit
fi

v="${1#v}"
case "$v" in ""|*[!0-9.]*) sed -n '2,6s/^# //p' "$0"; exit 2;; esac
[ -f "$key" ] || { echo "There is no signing key in $key"; exit 1; }
commit="$(git rev-parse --verify -q "v$v^{commit}")" || { echo "There is no tag v$v here. Run: git fetch --tags"; exit 1; }
git log -1 --format='Version '"$v"' is %h, %an, %ad: %s' "$commit"

work="build/release"
run . "$image" rm -rf "$work"; mkdir -p "$work/src" "$work/github"
git archive "$commit" | tar -x -C "$work/src"
echo "Building it here..."
run "$work/src" "$image" sh package.sh "$v" > "$work/build.log" 2>&1 || { tail -n 20 "$work/build.log"; exit 1; }
gh release download "v$v" -p SHA256SUMS -D "$work/github" || { echo "GitHub has no draft for v$v yet. Wait for its Release workflow."; exit 1; }
if ! cmp -s "$work/src/dist/SHA256SUMS" "$work/github/SHA256SUMS"; then
  echo "STOP: the programs GitHub built are not the ones this source gives. Nothing was signed."
  diff "$work/src/dist/SHA256SUMS" "$work/github/SHA256SUMS" || true
  exit 1
fi
echo "GitHub built exactly the same programs."
file="$work/src/dist/hadeck-$v.tar.gz"
withkey "$work/src" go run -buildvcs=false . sign "/keys/$name" "dist/hadeck-$v.tar.gz"
# Everything comes from here, so that nothing changed at GitHub since is published.
gh release upload "v$v" --clobber "$file" "$work"/src/dist/hadeck-*-* "$work/src/dist/SHA256SUMS"
gh release edit "v$v" --draft=false
echo "Version $v is signed and published."

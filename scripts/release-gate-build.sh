#!/usr/bin/env bash
set -euo pipefail

platform=$1
arch=$2
case "$platform" in linux|darwin) ;; *) exit 2 ;; esac
case "$arch" in
  x86_64) goarch=amd64 ;;
  aarch64) goarch=arm64 ;;
  *) exit 2 ;;
esac

name="omaseal-$platform-$arch"
dest="dist/$name"
mkdir -p dist
mkdir "$dest"
(
  cd engine
  # The Go internal linker supplies the ad-hoc signature for darwin/arm64.
  CGO_ENABLED=0 GOOS="$platform" GOARCH="$goarch" go build \
    -ldflags "-X main.version=$GITHUB_REF_NAME -X main.commit=${GITHUB_SHA:0:7}" \
    -o "../$dest/omaseal" .
)
cp README.md LICENSE "$dest/"
if [[ "$platform" == linux ]]; then
  jq -e --arg version "${GITHUB_REF_NAME#v}" '.version = $version' manifest.json > "$dest/manifest.json"
  cp BarWidget.qml Panel.qml PanelJobs.qml PanelModel.qml SecretsView.qml AgentSection.qml \
    AddEditForm.qml contrib/omaseal-provider.service "$dest/"
  mkdir "$dest/units" "$dest/hooks"
  cp contrib/systemd/omaseal-lockwatch.service "$dest/units/"
  cp contrib/omarchy/omaseal-plugin-update.hook "$dest/hooks/"
fi
tar -czf "$dest.tar.gz" -C dist "$name"

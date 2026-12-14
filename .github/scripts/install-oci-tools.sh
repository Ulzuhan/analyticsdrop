#!/usr/bin/env bash
set -euo pipefail

# All OCI tools come from Ubuntu. Do not refresh unrelated third-party
# repositories preinstalled on the runner or change its global APT settings.
sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$sources" ]]; then
  sources=/etc/apt/sources.list
fi

apt=(sudo timeout 300 apt-get
  -o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=-
  -o Acquire::Retries=3 -o Acquire::http::Timeout=30)
"${apt[@]}" update -qq
"${apt[@]}" install --no-install-recommends -y skopeo "$@"

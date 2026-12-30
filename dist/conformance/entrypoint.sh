#!/bin/sh
# Download and compile the lists once, then serve. The configuration is the
# conformance suite's env/dnsd/config.toml, mounted at /etc/ruddi.
set -eu
config=/etc/ruddi/config.toml
mkdir -p /data/lists
ruddi-listc update --config "$config" --dir /data/lists || echo "list update failed; serving without lists" >&2
exec ruddi-dnsd --config "$config" --lists /data/lists/lists.rbl

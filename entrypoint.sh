#!/bin/bash
set -e

# This script runs as root on container startup to fix volume permissions.
# Bind mounts often have UIDs that don't match the container's user.

echo "[entrypoint] Ensuring ownership of /app and /home/sequora for 'sequora' user..."
chown -R sequora:sequora /app /home/sequora

# Execute the application as the 'sequora' user
echo "[entrypoint] Dropping privileges to 'sequora' and executing command: $@"
exec gosu sequora "$@"

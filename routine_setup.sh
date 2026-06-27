#!/usr/bin/env bash
# Setup script for the receipt-pipeline Claude Code Routine.
# This runs once per cached environment build, not on every routine run --
# Claude Code on the web caches the result, so later runs start fast.
set -euo pipefail

echo "Installing Python dependencies..."
pip install --quiet \
    boto3 \
    requests \
    google-auth \
    google-auth-oauthlib \
    google-api-python-client \
    anthropic \
    playwright \
    python-dotenv

echo "Installing Playwright's Chromium browser..."
playwright install --with-deps chromium

echo "Setup complete."

#!/usr/bin/env bash
# The machine's global ~/.foundry/foundry.toml sets eth_rpc_url (forks every test).
# Run forge with a sandboxed HOME so only the local foundry.toml applies.
cd "$(dirname "$0")/.." && HOME="$PWD/cache/home" forge test "$@"

#!/bin/sh
# Stands in for nft in the leak matrix's "firewall cannot be installed"
# state, as on a host kernel without nf_tables.
echo "Error: Could not process rule: Operation not supported" >&2
exit 1

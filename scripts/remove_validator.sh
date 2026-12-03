#!/bin/bash
# remove_validator.sh — runbook for removing a stale validator from the live BaaLS PoA set
#
# Usage:
#   ./scripts/remove_validator.sh <stale_validator_pubkey_hex>
#
# Example:
#   ./scripts/remove_validator.sh abcd1234...
#
# Prerequisites:
#   - baalsd binary built and on PATH (or use ./target/release/baalsd)
#   - Authority wallet key in the BaaLS keystore
#   - Node data directory accessible
#   - SSH into VPS first, then run this script there

set -euo pipefail

STALE_KEY="${1:-}"
DATA_DIR="${BAALS_DATA_DIR:-./data}"
BINARY="${BAALSD:-./target/release/baalsd}"
SENDER="${BAALS_SENDER:-}"

if [[ -z "$STALE_KEY" ]]; then
    echo "Usage: $0 <stale_validator_pubkey_hex>"
    echo ""
    echo "First, list current validators to find the stale key:"
    echo "  $BINARY query validators --data-dir $DATA_DIR --json"
    exit 1
fi

echo "=== BaaLS Validator Removal Runbook ==="
echo ""
echo "Step 1: Confirm current validator set"
$BINARY query validators --data-dir "$DATA_DIR" --json
echo ""

echo "Step 2: Confirm chain head (to verify node is healthy)"
$BINARY query head --data-dir "$DATA_DIR"
echo ""

if [[ -z "$SENDER" ]]; then
    echo "BAALS_SENDER not set. Please set it to your authority wallet public key hex."
    echo "Example: export BAALS_SENDER=<your_pubkey_hex>"
    echo ""
    echo "Once set, run the change-validators command:"
    echo "  $BINARY tx change-validators \\"
    echo "    --sender \$BAALS_SENDER \\"
    echo "    --remove $STALE_KEY \\"
    echo "    --data-dir $DATA_DIR"
    exit 0
fi

echo "Step 3: Submit ValidatorSetChange to remove stale key"
echo "  Removing: $STALE_KEY"
echo "  Sender:   $SENDER"
echo ""
read -rp "Confirm removal? (yes/no): " CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
    echo "Aborted."
    exit 0
fi

$BINARY tx change-validators \
    --sender "$SENDER" \
    --remove "$STALE_KEY" \
    --data-dir "$DATA_DIR"

echo ""
echo "Step 4: Verify validator set after change"
$BINARY query validators --data-dir "$DATA_DIR" --json
echo ""
echo "Done. The stale validator will be inactive from the effective height onward."

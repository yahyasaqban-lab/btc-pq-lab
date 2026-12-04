#!/bin/zsh
# Wait for the mainnet node to finish syncing, snapshot the UTXO set, scan it, clean up.
cd "$HOME/Workspaces/projects/btc-pq-lab" || exit 1
LOG=results/scan.log
SNAP="$HOME/Workspaces/projects/btc-pq-lab/results/utxo.dat"
echo "$(date) waiting for sync" >> $LOG
while true; do
  info=$(bitcoin-cli getblockchaininfo 2>/dev/null)
  if [ -z "$info" ]; then echo "$(date) node not responding" >> $LOG; sleep 600; continue; fi
  ibd=$(echo "$info" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(int(d["initialblockdownload"] or d["blocks"]<d["headers"]))')
  [ "$ibd" = "0" ] && break
  sleep 600
done
echo "$(date) synced; dumping UTXO set" >> $LOG
rm -f "$SNAP"
bitcoin-cli -rpcclienttimeout=0 dumptxoutset "$SNAP" latest >> $LOG 2>&1 || { echo "$(date) DUMP FAILED" >> $LOG; echo failed > results/scan.done; exit 1; }
echo "$(date) scanning" >> $LOG
OQS_INSTALL_PATH=/opt/homebrew/opt/liboqs uv run python exposed_utxos.py "$SNAP" > results/exposed_utxos.txt 2>> $LOG \
  && echo ok > results/scan.done || { echo "$(date) SCAN FAILED" >> $LOG; echo failed > results/scan.done; }
rm -f "$SNAP"
echo "$(date) done" >> $LOG

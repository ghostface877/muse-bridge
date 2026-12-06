# claude_tools test pair - fake data only, no real wallets
Run in a-Shell Documents, with claude_tools.py in the same folder:
  python3 claude_tools.py amounts transfers.csv --wallets 0x1111111111111111111111111111111111111111,0x2222222222222222222222222222222222222222 --compare nyx.json
Expected:
  W1 $1,050,000.50 AGREE
  W2 $35,000.25 vs Nyx $135,000.25 DIFFERENT by $100,000.00 - internal transfer excluded, exit 2
  1 duplicate removed, 1 internal excluded, 1 bad row, 1 unpriced SHIB row

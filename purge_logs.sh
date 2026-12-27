#!/bin/bash
# Purge ALL NetTrack logged data (the GBs) but keep all config:
# users, groups, devices, settings, addons, rules, aliases, bypasses
# Cleans: nettrack.db usage tables + raw_traffic logs in vault.db (69GB)
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo bash $0)"
  exit 1
fi

echo "================ SIZE CHECK ================"
du -sh /var/lib/nettrack/nettrack.db /mnt/sdc1/logs/vault.db /mnt/sdc1/vault_backup.db 2>/dev/null

DB=/var/lib/nettrack/nettrack.db
VAULT=$(sqlite3 "$DB" "SELECT value FROM settings WHERE key='vault_db_path'" 2>/dev/null)
[ -z "$VAULT" ] && VAULT=/mnt/sdc1/logs/vault.db
VAULT_BACKUP=/mnt/sdc1/vault_backup.db

echo ""
echo "================ PURGING USAGE TABLES (nettrack.db) ================"
sqlite3 "$DB" <<'SQL'
DELETE FROM hourly_usage;
DELETE FROM device_usage;
SQL
sqlite3 "$DB" "VACUUM;"
echo "  done: $(du -h $DB | cut -f1) now"

echo ""
echo "================ PURGING RAW TRAFFIC LOGS: $VAULT ================"
echo "  (this is the 69GB one - dropping table, near-instant)"
sqlite3 "$VAULT" "DROP TABLE IF EXISTS raw_traffic;"
sqlite3 "$VAULT" "VACUUM;"
echo "  done: $(du -h $VAULT | cut -f1) now (daemon recreates the table on start)"

if [ -f "$VAULT_BACKUP" ]; then
  echo ""
  echo "================ PURGING OLD BACKUP: $VAULT_BACKUP ================"
  sqlite3 "$VAULT_BACKUP" "DROP TABLE IF EXISTS raw_traffic;" 2>/dev/null
  sqlite3 "$VAULT_BACKUP" "VACUUM;" 2>/dev/null
  echo "  done: $(du -h $VAULT_BACKUP | cut -f1) now"
fi

echo ""
echo "================ FINAL SIZE ================"
du -sh /var/lib/nettrack/nettrack.db /mnt/sdc1/logs/vault.db /mnt/sdc1/vault_backup.db 2>/dev/null
echo ""
echo "Remaining config (kept):"
for t in user_groups users registered_devices settings user_addons user_rules user_aliases quota_bypasses; do
  echo "  $t: $(sqlite3 $DB "SELECT COUNT(*) FROM $t" 2>/dev/null) rows"
done
echo "=============================================="
echo "Done. All logged requests deleted, all config kept."
echo "=============================================="

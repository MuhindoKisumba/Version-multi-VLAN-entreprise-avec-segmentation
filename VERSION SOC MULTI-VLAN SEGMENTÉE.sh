#!/bin/bash

# NMAP SOC MULTI-VLAN ENTREPRISE
# Scan segmenté + Analyse critique + GPG + Journalisation
############################################################

# ================= CONFIG =================
declare -A VLANS
VLANS["USERS"]="192.168.10.0/24"
VLANS["SERVERS"]="192.168.20.0/24"
VLANS["PRINTERS"]="192.168.30.0/24"
VLANS["DMZ"]="192.168.40.0/24"

GPG_RECIPIENT="security@entreprise.local"
BASE_DIR="/var/log/nmap_soc"
DATE=$(date +"%Y-%m-%d_%H-%M-%S")
SESSION_DIR="$BASE_DIR/session_$DATE"
LOGFILE="$SESSION_DIR/audit.log"

# ================= SECURITE =================
if [ "$EUID" -ne 0 ]; then
  echo "Exécuter en root."
  exit 1
fi

mkdir -p "$SESSION_DIR"
chmod 700 "$SESSION_DIR"
exec > >(tee -a "$LOGFILE") 2>&1

echo "===== SOC MULTI-VLAN SCAN ====="
echo "Date : $DATE"

# ================= FONCTIONS =================
analyze_vlan() {
    VLAN_NAME=$1
    VLAN_RANGE=$2
    REPORT="$SESSION_DIR/${VLAN_NAME}_critical.txt"

    echo "----- Scan VLAN $VLAN_NAME ($VLAN_RANGE) -----"

    # Scan segmenté
    nmap -sS -sV -O -p- \
    --script=vuln \
    --max-retries 2 \
    --host-timeout 10m \
    "$VLAN_RANGE" \
    -oX "$SESSION_DIR/${VLAN_NAME}.xml"

    # Extraction vulnérabilités critiques
    grep -iE "CVE-|critical|high|remote code execution|overflow|sql injection" \
    "$SESSION_DIR/${VLAN_NAME}.xml" > "$REPORT"

    COUNT=$(wc -l < "$REPORT")

    if [ "$COUNT" -ge 10 ]; then
        RISK="CRITIQUE "
    elif [ "$COUNT" -ge 5 ]; then
        RISK="ÉLEVÉ "
    elif [ "$COUNT" -ge 1 ]; then
        RISK="MODÉRÉ "
    else
        RISK="FAIBLE "
    fi

    echo "Total vulnérabilités critiques : $COUNT" >> "$REPORT"
    echo "Niveau de risque VLAN $VLAN_NAME : $RISK" >> "$REPORT"

    echo "VLAN $VLAN_NAME → $RISK"
}

# ================= SCAN PAR VLAN =================
for VLAN in "${!VLANS[@]}"; do
    analyze_vlan "$VLAN" "${VLANS[$VLAN]}"
done

# ================= HASH GLOBAL =================
sha256sum $SESSION_DIR/* > "$SESSION_DIR/hashes.sha256"

# ================= CHIFFREMENT GPG =================
if gpg --list-keys "$GPG_RECIPIENT" > /dev/null 2>&1; then
    for file in "$SESSION_DIR"/*; do
        gpg --yes --output "$file.gpg" --encrypt \
        --recipient "$GPG_RECIPIENT" "$file"
        shred -u "$file"
    done
    echo "Rapports chiffrés avec succès."
else
    echo "Clé GPG introuvable → chiffrement ignoré."
fi

logger "SOC multi-VLAN scan effectué le $DATE"

echo "===== ANALYSE MULTI-VLAN TERMINÉE ====="
echo "Rapports disponibles dans : $SESSION_DIR"

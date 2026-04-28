#!/bin/bash
# Usage: $0 <clusters_file.txt> <output.json|output.csv>
# clusters_file.txt format: subscription_id|resource_group|cluster_name
# without az tenet login, ACR Login and Docker login
# Input is list of clusters and single output file for all the clusters

# ---- Handle arguments ----
if [[ -z "$1" || -z "$2" ]]; then
    echo "Usage: $0 <clusters_file.txt> <output.json|output.csv>"
    exit 1
fi

CLUSTERS_FILE="$1"
OUTPUT_FILE="$2"

if [[ ! -f "$CLUSTERS_FILE" ]]; then
    echo "ERROR: Clusters file '$CLUSTERS_FILE' not found."
    exit 1
fi

if [[ ! -x "jq" ]]; then
    echo "ERROR: jq not found or not executable."
    echo "Run: curl -Lo jq https://github.com/stedolan/jq/releases/latest/download/jq-linux64 && chmod +x jq"
    exit 1
fi

if [[ "$OUTPUT_FILE" == *.json ]]; then
    FORMAT="json"
elif [[ "$OUTPUT_FILE" == *.csv ]]; then
    FORMAT="csv"
else
    echo "ERROR: Output file must end with .json or .csv"
    exit 1
fi

echo "Clusters file : $CLUSTERS_FILE"
echo "Output file   : $OUTPUT_FILE"
echo "Format        : $FORMAT"
echo "=================================================="

# ---- Prevent multiple instances ----
LOCK="/tmp/trivy_scanner.lock"
if [[ -e "$LOCK" ]]; then
    PID=$(cat "$LOCK")
    # Check if PID is alive AND is actually this script
    if kill -0 "$PID" 2>/dev/null && grep -q "trivy_scanner" /proc/"$PID"/cmdline 2>/dev/null; then
        echo "ERROR: Script already running (PID $PID). Abort."
        echo "If this is incorrect, run: rm -f $LOCK"
        exit 1
    else
        echo "WARNING: Stale lock found (PID $PID not running). Clearing and continuing."
        rm -f "$LOCK"
    fi
fi
echo $$ > "$LOCK"

# ---- Cache dir & cleanup ----
CACHE="/tmp/trivy-cache-$$"
mkdir -p "$CACHE"
trap 'rm -f "$LOCK" pods.json images.txt temp_*.json; rm -rf "$CACHE"; echo "Cleaned up."' EXIT

# ---- Check dependencies ----
for DEP in kubectl az trivy awk tr sort uniq; do
    command -v "$DEP" &>/dev/null || { echo "ERROR: '$DEP' not found."; exit 1; }
done

# ---- Clear stale Trivy locks ----
echo "Clearing any stale Trivy locks..."
pkill -f trivy 2>/dev/null || true
find ~/.cache/trivy /root/.cache/trivy /tmp -name "*.lock" -path "*/trivy/*" -delete 2>/dev/null || true
sleep 2
echo "Trivy locks cleared."
echo "=================================================="

# ---- Download Trivy DB once ----
echo "Downloading Trivy vulnerability database..."
if ! trivy image --download-db-only --cache-dir "$CACHE"; then
    echo "ERROR: Failed to download Trivy DB. Aborting."
    exit 1
fi
echo "Trivy DB ready."
echo "=================================================="

# ---- Initialize single output file ----
if [[ "$FORMAT" == "json" ]]; then
    echo "[" > "$OUTPUT_FILE"
else
    echo "Image,Cluster,SubscriptionID,ResourceGroup,Target,Type,VulnerabilityID,PackageName,InstalledVersion,FixedVersion,Severity,Description,PrimaryURL" > "$OUTPUT_FILE"
fi

# ---- Scan function with retry ----
scan_image() {
    local IMAGE="$1"
    local OUTPUT="$2"
    local RETRY=0
    while [[ $RETRY -lt 3 ]]; do
        trivy image \
            --skip-db-update \
            --cache-dir "$CACHE" \
            --timeout 5m \
            "$IMAGE" -f json -o "$OUTPUT" 2>/dev/null && return 0
        RETRY=$((RETRY + 1))
        echo "  WARNING: Retry $RETRY/3 for '$IMAGE' in 15s..."
        find "$CACHE" -name "*.lock" -delete 2>/dev/null || true
        sleep 15
    done
    echo "  ERROR: Skipping '$IMAGE' after 3 retries."
    return 1
}

# ---- Counters ----
TOTAL_CLUSTERS=0
FAILED_CLUSTERS=0
TOTAL_IMAGES=0
FAILED_IMAGES=0
TOTAL_VULNS=0
JSON_FIRST=true

# ---- Process each cluster ----
while IFS='|' read -r SUB RG CLUSTER || [[ -n "$SUB" ]]; do

    # Skip blank and comment lines
    [[ -z "$SUB" || "$SUB" == \#* ]] && continue

    # Trim whitespace
    SUB="${SUB// /}"
    RG="${RG// /}"
    CLUSTER="${CLUSTER// /}"

    [[ -z "$SUB" || -z "$RG" || -z "$CLUSTER" ]] && { echo "WARNING: Malformed line, skipping."; continue; }

    TOTAL_CLUSTERS=$((TOTAL_CLUSTERS + 1))

    echo ""
    echo "=================================================="
    echo "Cluster  : $CLUSTER"
    echo "RG       : $RG"
    echo "Sub ID   : $SUB"
    echo "=================================================="

    # Set Azure subscription
    echo "Setting Azure subscription..."
    if ! az account set --subscription "$SUB" 2>/dev/null; then
        echo "ERROR: Failed to set subscription '$SUB'. Skipping."
        FAILED_CLUSTERS=$((FAILED_CLUSTERS + 1))
        continue
    fi

    # Get AKS credentials
    echo "Fetching kubeconfig for '$CLUSTER'..."
    if ! az aks get-credentials --resource-group "$RG" --name "$CLUSTER" --overwrite-existing 2>/dev/null; then
        echo "ERROR: Failed to get credentials for '$CLUSTER'. Skipping."
        FAILED_CLUSTERS=$((FAILED_CLUSTERS + 1))
        continue
    fi

    # Collect images
    echo "Collecting images from '$CLUSTER'..."
    kubectl get pods --all-namespaces \
        -o jsonpath="{.items[*].spec['initContainers', 'containers'][*].image}" 2>/dev/null \
        | tr -s '[[:space:]]' '\n' \
        | sort \
        | uniq -c \
        | awk '{print $2}' > images.txt

    mapfile -t IMAGES < images.txt
    echo "Found ${#IMAGES[@]} unique images."

    if [[ ${#IMAGES[@]} -eq 0 ]]; then
        echo "WARNING: No images found for '$CLUSTER'. Skipping."
        FAILED_CLUSTERS=$((FAILED_CLUSTERS + 1))
        continue
    fi

    echo "--------------------------------------------------"

    CLUSTER_VULNS=0

    # Scan each image
    for IMAGE in "${IMAGES[@]}"; do
        echo "Scanning: $IMAGE"
        TEMP=$(mktemp temp_XXXXXX.json)
        TOTAL_IMAGES=$((TOTAL_IMAGES + 1))

        if ! scan_image "$IMAGE" "$TEMP"; then
            FAILED_IMAGES=$((FAILED_IMAGES + 1))
            rm -f "$TEMP"
            continue
        fi

        if [[ "$FORMAT" == "json" ]]; then
            [[ "$JSON_FIRST" == false ]] && echo "," >> "$OUTPUT_FILE"
            jq --arg c "$CLUSTER" --arg s "$SUB" --arg r "$RG" \
                '. + {ClusterName: $c, SubscriptionID: $s, ResourceGroup: $r}' \
                "$TEMP" >> "$OUTPUT_FILE"
            JSON_FIRST=false
        else
            COUNT=$(jq -r --arg img "$IMAGE" --arg c "$CLUSTER" --arg s "$SUB" --arg r "$RG" '
              .Results[]?
              | select(.Vulnerabilities != null)
              | . as $t
              | .Vulnerabilities[]
              | [
                  $img,
                  $c,
                  $s,
                  $r,
                  ($t.Target // ""),
                  ($t.Type // ""),
                  (.VulnerabilityID // ""),
                  (.PkgName // ""),
                  (.InstalledVersion // ""),
                  (.FixedVersion // ""),
                  (.Severity // ""),
                  (.Description // "" | gsub("\n"; " ") | gsub(","; ";")),
                  (.PrimaryURL // "")
                ]
              | @csv
            ' "$TEMP" | tee -a "$OUTPUT_FILE" | wc -l)
            CLUSTER_VULNS=$((CLUSTER_VULNS + COUNT))
            TOTAL_VULNS=$((TOTAL_VULNS + COUNT))
        fi

        rm -f "$TEMP"
    done

    echo "Cluster '$CLUSTER' done. Images: ${#IMAGES[@]} | Vulns: $CLUSTER_VULNS"
    echo "--------------------------------------------------"

done < "$CLUSTERS_FILE"

# ---- Finalize JSON ----
[[ "$FORMAT" == "json" ]] && echo "]" >> "$OUTPUT_FILE"

# ---- Summary ----
echo ""
echo "=================================================="
echo " SCAN COMPLETE"
echo "=================================================="
echo " Output file  : $OUTPUT_FILE"
echo " Clusters     : $TOTAL_CLUSTERS (failed: $FAILED_CLUSTERS)"
echo " Images       : $TOTAL_IMAGES (failed: $FAILED_IMAGES)"
[[ "$FORMAT" == "csv" ]] && echo " Vulns found  : $TOTAL_VULNS"
echo "=================================================="

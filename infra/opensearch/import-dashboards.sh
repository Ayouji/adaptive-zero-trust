#!/bin/bash
set -e

OPENSEARCH_DASHBOARDS_URL="http://localhost:5601"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
EXPORT_FILE="$SCRIPT_DIR/export.ndjson"

echo "Waiting for OpenSearch Dashboards to be ready..."
while ! curl -s "$OPENSEARCH_DASHBOARDS_URL/api/status" | grep -q '"state":"green"\|"state":"yellow"'; do
  sleep 5
done
echo "OpenSearch Dashboards is ready."

echo "Importing Dashboards and Visualizations..."
curl -X POST "$OPENSEARCH_DASHBOARDS_URL/api/saved_objects/_import?createNewCopies=true" \
  -H "osd-xsrf: true" \
  --form file=@"$EXPORT_FILE"

echo ""
echo "Import completed successfully."

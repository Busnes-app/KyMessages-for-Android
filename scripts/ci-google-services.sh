#!/usr/bin/env bash
set -euo pipefail
# Generates a non-functional placeholder app/google-services.json for CI builds of krotriPlay.
# Non-Play variants disable google-services tasks by name and never read this file.
# Release builds reject this placeholder and require secrets.GOOGLE_SERVICES_JSON.
if [ -f app/google-services.json ]; then
  exit 0
fi
cat > app/google-services.json <<'EOF'
{
  "project_info": {
    "project_number": "000000000000",
    "project_id": "kymessages-ci-placeholder",
    "storage_bucket": "kymessages-ci-placeholder.appspot.com"
  },
  "client": [
    {
      "client_info": {
        "mobilesdk_app_id": "1:000000000000:android:0000000000000000000000",
        "android_client_info": {
          "package_name": "org.kysecurity.messages"
        }
      },
      "oauth_client": [],
      "api_key": [
        {
          "current_key": "AIzaSyPlaceholderKeyForCIOnly000000000000"
        }
      ],
      "services": {
        "appinvite_service": {
          "other_platform_oauth_client": []
        }
      }
    }
  ],
  "configuration_version": "1"
}
EOF

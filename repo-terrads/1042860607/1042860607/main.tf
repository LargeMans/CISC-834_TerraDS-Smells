terraform {
  required_providers {
    http = {
      source  = "hashicorp/http"
      version = "~> 3.0"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.9"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.0"
    }
    null = {
      source  = "hashicorp/null"
      version = "~> 3.0"
    }
    external = {
      source  = "hashicorp/external"
      version = "~> 2.0"
    }
  }
  required_version = ">= 1.0"
}

# Load environment variables from .env file
data "external" "env_vars" {
  program = ["sh", "-c", "if [ -f .env ]; then grep '^TENABLE_' .env | sed 's/^/\"/' | sed 's/=/\":\"/' | sed 's/$/\"/' | tr '\\n' ',' | sed 's/,$//' | sed 's/^/{/' | sed 's/$/}/'; else echo '{}'; fi"]
}

locals {
  # Use .env values if available, otherwise fall back to terraform variables
  tenable_access_key = try(data.external.env_vars.result.TENABLE_ACCESS_KEY, var.tenable_access_key)
  tenable_secret_key = try(data.external.env_vars.result.TENABLE_SECRET_KEY, var.tenable_secret_key)
  tenable_api_url    = try(data.external.env_vars.result.TENABLE_API_URL, var.tenable_api_url != "" ? var.tenable_api_url : "https://cloud.tenable.com")

  api_headers = {
    "X-APIKeys"    = "accessKey=${local.tenable_access_key};secretKey=${local.tenable_secret_key}"
    "Content-Type" = "application/json"
    "Accept"       = "application/json"
  }

  base_url = local.tenable_api_url
}

# Validation to ensure credentials are loaded
resource "null_resource" "validate_credentials" {
  triggers = {
    access_key = local.tenable_access_key
    secret_key = local.tenable_secret_key
  }

  provisioner "local-exec" {
    command = <<-EOT
      if [ -z "${local.tenable_access_key}" ] || [ -z "${local.tenable_secret_key}" ]; then
        echo "Error: Tenable credentials not found. Please ensure TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY are set in .env file" >&2
        exit 1
      fi
    EOT
  }
}

# Create or update scan configurations
resource "null_resource" "create_scan_config" {
  for_each = var.scan_configurations

  triggers = {
    config_key  = each.key
    name        = each.value.name
    create_hash = sha256("${each.key}-${each.value.name}-${jsonencode(each.value.targets)}-${jsonencode(each.value.schedule)}-${jsonencode(each.value.scan_policy)}-${jsonencode(each.value.notification_settings)}-${jsonencode(each.value.tags)}")
    base_url    = local.base_url
    access_key  = local.tenable_access_key
    secret_key  = local.tenable_secret_key
  }

  depends_on = [null_resource.validate_credentials]

  provisioner "local-exec" {
    environment = {
      SCHEDULE_ENABLED   = each.value.schedule.enabled
      SCHEDULE_RRULE     = try(each.value.schedule.rrule, "")
      SCHEDULE_STARTTIME = try(each.value.schedule.starttime, "")
      SCHEDULE_TIMEZONE  = try(each.value.schedule.timezone, "UTC")
      SCHEDULE_LAUNCH    = try(each.value.schedule.launch, "")
    }
    command = <<-EOT
      search_response=$(curl -s -X POST "${local.base_url}/was/v2/configs/search" \
        -H "X-APIKeys: accessKey=${local.tenable_access_key};secretKey=${local.tenable_secret_key}" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        -d '{}')

      config_id=$(echo "$search_response" | jq -r --arg name "${each.value.name}" '.items[] | select(.name == $name) | .config_id' | head -n1)

      cat > "/tmp/${each.key}_config.json" <<EOF
{
  "name": "${each.value.name}",
  "description": "${each.value.description}",
  "targets": ${jsonencode(each.value.targets)},
  "template_id": "${each.value.template_id}",
  "owner_id": "${each.value.owner_id}",
  "settings": ${jsonencode(merge(
    {
      enabled      = true,
      text_targets = join("\n", each.value.targets)
    },
    each.value.scan_policy,
    each.value.notification_settings.enabled ? {
      notifications = {
        enabled         = each.value.notification_settings.enabled,
        email_addresses = each.value.notification_settings.email_addresses,
        webhook_url     = each.value.notification_settings.webhook_url
      }
    } : {}
))},
  "tags": ${jsonencode(each.value.tags)}
}
EOF

      if [ "$SCHEDULE_ENABLED" = "true" ]; then
        jq --arg rrule "$SCHEDULE_RRULE" \
           --arg starttime "$SCHEDULE_STARTTIME" \
           --arg timezone "$SCHEDULE_TIMEZONE" \
           --arg launch "$SCHEDULE_LAUNCH" \
           '. + {"schedule": {"enabled": true, "rrule": $rrule, "starttime": $starttime, "timezone": $timezone, "launch": $launch}}' \
           "/tmp/${each.key}_config.json" > "/tmp/${each.key}_config_with_schedule.json"
        mv "/tmp/${each.key}_config_with_schedule.json" "/tmp/${each.key}_config.json"
      fi

      if [ -n "$config_id" ]; then
        echo "Updating existing configuration ${each.key} ($config_id)"
        response=$(curl -s -X PUT "${local.base_url}/was/v2/configs/$config_id" \
          -H "X-APIKeys: accessKey=${local.tenable_access_key};secretKey=${local.tenable_secret_key}" \
          -H "Content-Type: application/json" \
          -H "Accept: application/json" \
          -w "\n%%{http_code}" \
          -d @"/tmp/${each.key}_config.json")
      else
        echo "Creating configuration ${each.key}"
        response=$(curl -s -X POST "${local.base_url}/was/v2/configs" \
          -H "X-APIKeys: accessKey=${local.tenable_access_key};secretKey=${local.tenable_secret_key}" \
          -H "Content-Type: application/json" \
          -H "Accept: application/json" \
          -w "\n%%{http_code}" \
          -d @"/tmp/${each.key}_config.json")
        response_body=$(echo "$response" | head -n -1)
        config_id=$(echo "$response_body" | jq -r '.config_id')
      fi

      rm -f "/tmp/${each.key}_config.json"

      http_code=$(echo "$response" | tail -n1)
      response_body=$(echo "$response" | head -n -1)

      if [ "$http_code" != "200" ] && [ "$http_code" != "202" ]; then
        echo "Failed to create or update configuration '${each.key}'. Status: $http_code, Response: $response_body" >&2
        exit 1
      fi

      echo "Configuration ID: $config_id"
    EOT
}

provisioner "local-exec" {
  when    = destroy
  command = <<-EOT
      search_response=$(curl -s -X POST "${self.triggers.base_url}/was/v2/configs/search" \
        -H "X-APIKeys: accessKey=${self.triggers.access_key};secretKey=${self.triggers.secret_key}" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        -d '{}')
      config_id=$(echo "$search_response" | jq -r --arg name "${self.triggers.name}" '.items[] | select(.name == $name) | .config_id' | head -n1)
      if [ -n "$config_id" ]; then
        curl -s -X DELETE "${self.triggers.base_url}/was/v2/configs/$config_id" \
          -H "X-APIKeys: accessKey=${self.triggers.access_key};secretKey=${self.triggers.secret_key}"
      fi
    EOT
}
}



# Launch scans for configurations with auto_launch enabled
resource "null_resource" "launch_scan" {
  for_each = {
    for scan_key, scan in var.scan_configurations : scan_key => scan
    if try(scan.launch_settings.auto_launch, false)
  }

  triggers = {
    config_id = local.config_ids_map[each.key]
  }

  provisioner "local-exec" {
    environment = {
      CONFIG_ID          = local.config_ids_map[each.key]
      SCHEDULE_ENABLED   = each.value.schedule.enabled
      SCHEDULE_RRULE     = try(each.value.schedule.rrule, "")
      SCHEDULE_STARTTIME = try(each.value.schedule.starttime, "")
      SCHEDULE_TIMEZONE  = try(each.value.schedule.timezone, "UTC")
      SCHEDULE_LAUNCH    = try(each.value.schedule.launch, "")
    }
    command = <<-EOT
      config_id="$CONFIG_ID"

      response=$(curl -s -X POST "${local.base_url}/was/v2/configs/$config_id/scans" \
        -H "X-APIKeys: accessKey=${local.tenable_access_key};secretKey=${local.tenable_secret_key}" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        -w "\n%%{http_code}")
      
      http_code=$(echo "$response" | tail -n1)
      response_body=$(echo "$response" | head -n -1)
      
      if [ "$http_code" != "200" ] && [ "$http_code" != "202" ]; then
        echo "Failed to launch Tenable WAS scan '${each.key}'. Status: $http_code, Response: $response_body" >&2
        exit 1
      fi
      
      # Save scan response
      echo "$response_body" > "${path.module}/.terraform/${each.key}_scan_response.json"
    EOT
  }

  depends_on = [null_resource.create_scan_config]
}

# Read all scan configurations from Tenable WAS using search endpoint
data "http" "all_scans" {
  url    = "${local.base_url}/was/v2/configs/search"
  method = "POST"

  request_headers = {
    "X-APIKeys"    = "accessKey=${local.tenable_access_key};secretKey=${local.tenable_secret_key}"
    "Accept"       = "application/json"
    "Content-Type" = "application/json"
  }

  # Empty body to get all scan configurations
  request_body = jsonencode({})

  depends_on = [null_resource.create_scan_config]

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "Failed to fetch all scans from Tenable API. Status: ${self.status_code}, Response: ${self.response_body}"
    }
  }
}

# Local values for outputs derived from Tenable API
locals {
  all_scans_response = jsondecode(data.http.all_scans.response_body)

  name_to_id_map = {
    for scan in try(local.all_scans_response.items, []) : scan.name => scan.config_id
  }

  config_ids_map = {
    for scan_key, scan in var.scan_configurations :
    scan_key => try(local.name_to_id_map[scan.name], "")
  }

  # Create a map of all scans with enhanced information
  all_scans = {
    for scan in try(local.all_scans_response.items, []) : scan.config_id => {
      config_id            = scan.config_id
      name                 = scan.name
      description          = try(scan.description, "")
      target               = try(scan.target, "")
      target_count         = try(scan.target_count, 0)
      owner_id             = try(scan.owner_id, "")
      template_id          = try(scan.template_id, "")
      is_shared            = try(scan.is_shared, false)
      in_trash             = try(scan.in_trash, false)
      in_remediation       = try(scan.in_remediation, false)
      created_at           = try(scan.created_at, "")
      updated_at           = try(scan.updated_at, "")
      last_scan            = try(scan.last_scan, null)
      managed_by_terraform = contains(values(local.config_ids_map), scan.config_id)
      terraform_scan_key = try([
        for tf_scan_key, tf_config_id in local.config_ids_map : tf_scan_key
        if tf_config_id == scan.config_id
      ][0], null)
    }
  }

  # Filter scans managed by Terraform
  terraform_managed_scans = {
    for config_id, scan in local.all_scans : config_id => scan
    if scan.managed_by_terraform
  }

  # Filter scans NOT managed by Terraform (orphaned/manual scans)
  unmanaged_scans = {
    for config_id, scan in local.all_scans : config_id => scan
    if !scan.managed_by_terraform
  }

  # Filter scans in trash
  trash_scans = {
    for config_id, scan in local.all_scans : config_id => scan
    if scan.in_trash
  }

  # Filter active scans (not in trash) for cleaner metrics
  active_scans = {
    for config_id, scan in local.all_scans : config_id => scan
    if !scan.in_trash
  }

  # Filter active terraform-managed scans (excluding trash)
  active_terraform_managed_scans = {
    for config_id, scan in local.all_scans : config_id => scan
    if scan.managed_by_terraform && !scan.in_trash
  }

  # Filter active unmanaged scans (excluding trash)
  active_unmanaged_scans = {
    for config_id, scan in local.all_scans : config_id => scan
    if !scan.managed_by_terraform && !scan.in_trash
  }
}
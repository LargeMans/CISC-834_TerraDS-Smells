output "config_ids" {
  description = "Map of scan identifiers to their Tenable WAS configuration IDs"
  value       = local.config_ids_map
}

output "scan_details" {
  description = "Map of scan identifiers to their detailed information"
  value = {
    for scan_key, scan in var.scan_configurations : scan_key => {
      config_id   = try(local.config_ids_map[scan_key], "")
      scan_name   = scan.name
      targets     = scan.targets
      status      = "created"
      auto_launch = try(scan.launch_settings.auto_launch, false)
      tags        = scan.tags
    }
  }
}

output "scan_summaries" {
  description = "Simplified summary of all scans for quick reference"
  value = {
    for scan_key, scan in var.scan_configurations : scan_key => {
      name        = scan.name
      target_count = length(scan.targets)
      frequency   = try(scan.schedule.enabled, false) ? try(scan.schedule.launch, "SCHEDULED") : "ONETIME"
      auto_launch = try(scan.launch_settings.auto_launch, false)
      environment = try(scan.tags.Environment, "untagged")
    }
  }
}

output "scan_count" {
  description = "Total number of scans configured"
  value       = length(var.scan_configurations)
}

# Note: These outputs will only be populated after terraform apply
# During plan phase, they will show as unknown/empty since no API calls are made
output "scan_configurations_planned" {
  description = "Scan configurations that will be created (available during plan)"
  value = {
    for scan_key, scan in var.scan_configurations : scan_key => {
      name = scan.name
      targets = scan.targets
      template_id = scan.template_id
      owner_id = scan.owner_id
    }
  }
}

output "drift_detection_info" {
  description = "Information about drift detection and how to sync with remote state"
  value = {
    instructions = "To detect and fix configuration drift (changes made outside Terraform):"
    command_template = "terraform apply -var='force_sync=YYYY-MM-DDTHH:MM:SSZ'"
    example_command = "terraform apply -var='force_sync=2024-01-15T10:30:00Z'"
    explanation = "This will compare current Terraform config with actual Tenable state and revert any manual changes"
    current_force_sync = var.force_sync == "" ? "not set" : var.force_sync
  }
}

output "all_scans_in_tenable" {
  description = "All scan configurations in Tenable WAS (both managed and unmanaged by Terraform)"
  value = local.all_scans
}

output "terraform_managed_scans" {
  description = "Scans that are managed by this Terraform configuration"
  value = local.terraform_managed_scans
}

output "unmanaged_scans" {
  description = "Scans in Tenable that are NOT managed by Terraform (manual/orphaned scans)"
  value = local.unmanaged_scans
}

output "scan_summary" {
  description = "Summary of all scans in Tenable WAS"
  value = {
    # Active scans (excluding trash) - primary metrics users should see
    active_scans = length(local.active_scans)
    active_terraform_managed = length(local.active_terraform_managed_scans)
    active_unmanaged = length(local.active_unmanaged_scans)
    active_terraform_managed_percentage = length(local.active_scans) > 0 ? floor((length(local.active_terraform_managed_scans) / length(local.active_scans)) * 100) : 0
    
    # Trash scans - separate category for visibility
    trash_scans = length(local.trash_scans)
    
    # Total counts (including trash) for completeness
    total_scans = length(local.all_scans)
    total_terraform_managed = length(local.terraform_managed_scans)
    total_unmanaged = length(local.unmanaged_scans)
  }
}
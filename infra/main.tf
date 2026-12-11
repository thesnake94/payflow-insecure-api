terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project_id" {
  description = "Identifiant du projet GCP autorisé à héberger PayFlow."
  type        = string
}

variable "encryption_key_id" {
  description = "Identifiant d’une clé Cloud KMS dans europe-west1. Les comptes de service GCS et Cloud SQL doivent pouvoir l’utiliser."
  type        = string
}

variable "access_log_bucket" {
  description = "Nom d’un bucket de journalisation GCS existant, distinct du bucket de données."
  type        = string
}

provider "google" {
  project = var.project_id
  region  = "europe-west1"
}

resource "google_storage_bucket" "payflow_invoices" {
  name                        = "${var.project_id}-payflow-invoices"
  location                    = "EUROPE-WEST1"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  encryption {
    default_kms_key_name = var.encryption_key_id
  }

  logging {
    log_bucket        = var.access_log_bucket
    log_object_prefix = "payflow-invoices"
  }
}

resource "google_compute_network" "payflow" {
  name                    = "payflow-private"
  auto_create_subnetworks = false
}

resource "google_compute_global_address" "cloud_sql" {
  name          = "payflow-cloud-sql-private"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.payflow.id
}

resource "google_service_networking_connection" "cloud_sql" {
  network                 = google_compute_network.payflow.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.cloud_sql.name]
}

# Le VPC ne comporte aucune règle d'entrée SSH ou PostgreSQL.
resource "google_sql_database_instance" "payflow_db" {
  name                  = "payflow-postgres-prod"
  database_version      = "POSTGRES_15"
  region                = "europe-west1"
  deletion_protection   = true
  encryption_key_name   = var.encryption_key_id
  depends_on            = [google_service_networking_connection.cloud_sql]

  settings {
    tier                        = "db-custom-2-7680"
    availability_type           = "REGIONAL"
    disk_autoresize             = true
    deletion_protection_enabled = true

    ip_configuration {
      ipv4_enabled                                  = false
      private_network                               = google_compute_network.payflow.id
      ssl_mode                                      = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
      enable_private_path_for_google_cloud_services = false
    }

    backup_configuration {
      enabled                        = true
      start_time                     = "03:00"
      location                       = "eu"
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = 14
        retention_unit   = "COUNT"
      }
    }

    dynamic "database_flags" {
      for_each = {
        "cloudsql.enable_pgaudit" = "on"
        log_checkpoints         = "on"
        log_connections         = "on"
        log_disconnections      = "on"
        log_duration            = "on"
        log_error_verbosity     = "default"
        log_executor_stats      = "off"
        log_hostname            = "off"
        log_lock_waits          = "on"
        log_min_duration_statement = "-1"
        log_min_messages        = "warning"
        log_min_error_statement = "error"
        log_parser_stats        = "off"
        log_planner_stats       = "off"
        log_statement           = "ddl"
        log_statement_stats     = "off"
        log_temp_files          = "0"
      }
      content {
        name  = database_flags.key
        value = database_flags.value
      }
    }
  }
}

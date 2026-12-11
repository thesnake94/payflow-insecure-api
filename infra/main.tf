terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

variable "project_id" {
  description = "Identifiant du projet GCP autoris� � h�berger PayFlow."
  type        = string
}

variable "encryption_key_id" {
  description = "Identifiant d'une cl� Cloud KMS dans europe-west1. Les comptes de service GCS et Cloud SQL doivent pouvoir l'utiliser."
  type        = string
}

variable "access_log_bucket" {
  description = "Nom d'un bucket de journalisation GCS existant, distinct du bucket de donn�es."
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

resource "google_compute_firewall" "deny_ingress" {
  name          = "payflow-deny-ingress"
  network       = google_compute_network.payflow.id
  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }

  log_config {
    metadata = "EXCLUDE_ALL_METADATA"
  }
}

resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true
  encryption_key_name = var.encryption_key_id
  depends_on          = [google_service_networking_connection.cloud_sql]

  settings {
    edition                     = "ENTERPRISE_PLUS"
    tier                        = "db-perf-optimized-N-2"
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

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "log_duration"
      value = "on"
    }

    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    database_flags {
      name  = "log_executor_stats"
      value = "off"
    }

    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }

    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }

    database_flags {
      name  = "log_min_messages"
      value = "error"
    }

    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }

    database_flags {
      name  = "log_parser_stats"
      value = "off"
    }

    database_flags {
      name  = "log_planner_stats"
      value = "off"
    }

    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    database_flags {
      name  = "log_statement_stats"
      value = "off"
    }

    database_flags {
      name  = "log_temp_files"
      value = "0"
    }
  }
}

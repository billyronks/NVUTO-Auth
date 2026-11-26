terraform {
  required_version = ">= 1.8.0"
}

variable "postgres_version" {
  type        = string
  default     = "18"
  description = "ADR-004 Hard Law: Both NVUTO-Auth and Ory Hydra OSS run strictly on supported PostgreSQL 18."
  validation {
    condition     = var.postgres_version == "18"
    error_message = "ADR-004 requires PostgreSQL 18."
  }
}

output "database_engine_contract" {
  value = {
    nvuto_auth_engine = "postgresql-${var.postgres_version}"
    ory_hydra_engine  = "postgresql-${var.postgres_version}"
    yugabytedb_allowed = false
  }
}

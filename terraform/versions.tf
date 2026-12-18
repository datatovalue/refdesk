terraform {
  required_version = ">= 1.7"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0, < 9.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.0, < 9.0"
    }
  }
}

provider "google" {
  project = var.billing_project_id
  region  = var.region
}

provider "google-beta" {
  project = var.billing_project_id
  region  = var.region
}

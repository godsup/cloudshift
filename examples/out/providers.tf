terraform {
  required_providers {
    stackit = {
      source = "stackitcloud/stackit"
      # Pin a version once you have a plan that passes in a sandbox project.
    }
  }
}

# Credentials come from the environment or ~/.stackit/credentials.json
# (see the provider docs); nothing secret is written here.
provider "stackit" {
  default_region = var.region
}

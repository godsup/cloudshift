variable "project_id" {
  type        = string
  description = "ID of the STACKIT project that will own every resource."
}

variable "region" {
  type        = string
  description = "STACKIT region."
  default     = "eu01"
}

variable "availability_zones" {
  type        = list(string)
  description = "STACKIT availability zones, in the order AWS zones a, b, c map to."
  default     = ["eu01-1", "eu01-2", "eu01-3"]
}

variable "image_id_web" {
  type        = string
  description = "STACKIT image ID to boot web from (replaces AWS image ami-0123)."
}

variable "certificate_private_key_example_com" {
  type        = string
  description = "PEM private key of the certificate for example.com, www.example.com."
  sensitive   = true
}

variable "certificate_public_key_example_com" {
  type        = string
  description = "PEM certificate (with chain) for example.com, www.example.com."
}

variable "certificate_private_key_legacy_example_com" {
  type        = string
  description = "PEM private key of the certificate for legacy.example.com."
  sensitive   = true
}

variable "certificate_public_key_legacy_example_com" {
  type        = string
  description = "PEM certificate (with chain) for legacy.example.com."
}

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

variable "image_id_app" {
  type        = string
  description = "STACKIT image ID to boot app-1 from (replaces AWS image ami-0abcd1234)."
}

variable "machine_type_gpu" {
  type        = string
  description = "STACKIT machine type for gpu-1 (source type: p3.2xlarge)."
}

variable "image_id_gpu" {
  type        = string
  description = "STACKIT image ID to boot gpu-1 from (replaces AWS image ami-0gpu)."
}

variable "image_id_web" {
  type        = string
  description = "STACKIT image ID to boot web-1 from (replaces AWS image ami-0abcd1234)."
}

variable "certificate_private_key_site_example_com" {
  type        = string
  description = "PEM private key of the certificate for site.example.com, www.site.example.com."
  sensitive   = true
}

variable "certificate_public_key_site_example_com" {
  type        = string
  description = "PEM certificate (with chain) for site.example.com, www.site.example.com."
}

variable "certificate_private_key_shop_example_org" {
  type        = string
  description = "PEM private key of the certificate for shop.example.org."
  sensitive   = true
}

variable "certificate_public_key_shop_example_org" {
  type        = string
  description = "PEM certificate (with chain) for shop.example.org."
}

variable "machine_type_internal_default" {
  type        = string
  description = "STACKIT machine type for the placeholder node pool of internal-tools."
}

variable "machine_type_platform_gpu" {
  type        = string
  description = "STACKIT machine type for node pool gpu of platform (source type: g5.xlarge)."
}

variable "bucket_names" {
  type    = list(string)
  default = ["bucket-c", "bucket-a", "bucket-b"]
}

variable "create_buckets" {
  type    = bool
  default = true
}

resource "aws_s3_bucket" "conditional" {
  for_each = var.create_buckets ? toset(var.bucket_names) : []

  bucket = each.value
}

resource "aws_lb" "toset_attribute" {
  name    = "example"
  subnets = toset(["subnet-c", "subnet-a", "subnet-b", "subnet-a"])
}

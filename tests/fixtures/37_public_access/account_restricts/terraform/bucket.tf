# The bucket's Block Public Access is all off; the account's
# RestrictPublicBuckets is on (the most restrictive combination applies).
resource "aws_s3_bucket" "press_kit" {
  bucket = "acme-press-kit"
}

resource "aws_s3_bucket_ownership_controls" "press_kit" {
  bucket = aws_s3_bucket.press_kit.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "press_kit" {
  bucket                  = aws_s3_bucket.press_kit.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "press_kit" {
  bucket = aws_s3_bucket.press_kit.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.press_kit.arn}/*"
    }]
  })
}

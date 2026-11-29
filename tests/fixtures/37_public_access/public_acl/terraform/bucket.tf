# ACLs enabled (ObjectWriter) and a public-read bucket ACL, which public
# ACL settings neither block nor ignore. No bucket policy.
resource "aws_s3_bucket" "press_kit" {
  bucket = "acme-press-kit"
}

resource "aws_s3_bucket_ownership_controls" "press_kit" {
  bucket = aws_s3_bucket.press_kit.id
  rule {
    object_ownership = "ObjectWriter"
  }
}

resource "aws_s3_bucket_acl" "press_kit" {
  depends_on = [aws_s3_bucket_ownership_controls.press_kit]
  bucket     = aws_s3_bucket.press_kit.id
  acl        = "public-read"
}

resource "aws_s3_bucket_public_access_block" "press_kit" {
  bucket                  = aws_s3_bucket.press_kit.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Item 9: the bucket policy names another role, not on any path.
resource "aws_s3_bucket_policy" "customer_pii" {
  bucket = aws_s3_bucket.customer_pii.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AuditorReads"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::111122223333:role/auditor" }
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.customer_pii.arn}/*"
    }]
  })
}

# Item 9: the bucket policy names the role by its exact ARN: the access is
# likely intended.
resource "aws_s3_bucket_policy" "customer_pii" {
  bucket = aws_s3_bucket.customer_pii.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PaymentsApiReads"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.payments_api.arn }
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.customer_pii.arn}/*"
    }]
  })
}

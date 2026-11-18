resource "aws_s3_bucket" "s3" {
  bucket = "week7-dsg-bucket-george"

  tags = {
    Name        = "My bucket"
    Environment = "Dev"
  }
}

# Retreive the secret named "wordpress" with the generated "wordpress_password" 
data "kubernetes_secret" "wordpress_password" {
  metadata {
    name = "wordpress"
    namespace = kubernetes_namespace.wordpress.id
  }

  depends_on = [ helm_release.wordpress ]
}

# Extract secret as an output variable of the wordpress module
output wordpress_password {
  value       = data.kubernetes_secret.wordpress_password.data["wordpress-password"]
  sensitive   = true
  description = "the generated password for the wordpress user"
}


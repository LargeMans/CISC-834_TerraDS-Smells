module "traefik" {
  source = "./traefik"
}

module "whoami" {
  source = "./whoami"
}

module "wordpress" {
  source = "./wordpress"
}

# Allows retrieval of the "user" password with the following command :
#
# tofu output -json | jq -r '.wordpress_password.value'
#
output "wordpress_password" {
  sensitive = true
  value     = module.wordpress.wordpress_password
}

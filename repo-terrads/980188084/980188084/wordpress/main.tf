
resource "kubernetes_namespace" "wordpress" {
  metadata {
    name = "wordpress"
  }
}

# See http://whoami.dev.localhost
resource "helm_release" "wordpress" {
  name      = "wordpress"
  namespace = kubernetes_namespace.wordpress.id

  repository = "oci://registry-1.docker.io/bitnamicharts"
  chart      = "wordpress"
  values = [templatefile("${path.module}/helm/values.yml.tpl", {
    host  = var.host
  })]
}


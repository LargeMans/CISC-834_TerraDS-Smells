# Create traefik namespace, same as :
#
# kubectl create namespace traefik
#
resource "kubernetes_namespace" "traefik" {
  metadata {
    name = "traefik"
  }
}

# Deploy traefik with helm, same as :
#
# helm -n traefik upgrade --install traefik oci://ghcr.io/traefik/helm/traefik -f traefik/helm/values.yml
#
resource "helm_release" "traefik" {
  name      = "traefik"
  namespace = kubernetes_namespace.traefik.id

  repository = "oci://ghcr.io/traefik/helm"
  chart      = "traefik"

  values = [file("${path.module}/helm/values.yml")]
}

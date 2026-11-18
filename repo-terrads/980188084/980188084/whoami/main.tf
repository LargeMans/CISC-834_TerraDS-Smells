resource "kubernetes_namespace" "whoami" {
  metadata {
    name = "whoami"
  }
}

# note that http://whoami.dev.localhost is the default ingress host
resource "helm_release" "whoami" {
  name      = "whoami"
  namespace = kubernetes_namespace.whoami.id

  repository = "oci://ghcr.io/mborne/helm-charts/"
  chart      = "whoami"

  set {
    name  = "replicaCount"
    value = "2"
  }

  set {
    name  = "ingress.enabled"
    value = "true"
  }

}
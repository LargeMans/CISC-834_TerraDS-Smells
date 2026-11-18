resource "kubernetes_deployment" "nginx" {
  metadata {
    name = "nginx-microservice"
    labels = {
      App = "NginxMicroservice"
    }
  }

  spec {
    replicas = 2
    selector {
      match_labels = {
        App = "NginxMicroservice"
      }
    }
    template {
      metadata {
        labels = {
          App = "NginxMicroservice"
        }
      }
      spec {
        container {
          image = "nginx:latest"
          name  = "nginx"
          port {
            container_port = 80
          }
        }
      }
    }
  }
}

resource "kubernetes_service" "nginx" {
  metadata {
    name = "nginx-service"
  }
  spec {
    selector = {
      App = kubernetes_deployment.nginx.metadata[0].labels.App
    }
    port {
      port        = 80
      target_port = 80
    }
    type = "LoadBalancer" # This creates an AWS Classic Load Balancer
  }
}
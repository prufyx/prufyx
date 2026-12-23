ui                                  = true
cluster_name                        = "own-manifests"
disable_mlock                       = true
log_level                           = "info"
log_format                          = "standard"
log_requests_level                  = "info"
default_lease_ttl                   = "768h"
max_lease_ttl                       = "768h"
default_max_request_duration        = "90s"
pid_file                            = "/tmp/vault.pid"
plugin_directory                    = "/vault/plugins"
raw_storage_endpoint                = false
introspection_endpoint              = false
enable_response_header_hostname     = true
enable_response_header_raft_node_id = true

listener "tcp" {
  address              = "[::]:8200"
  cluster_address      = "[::]:8201"
  tls_disable          = 1
  max_request_size     = 33554432
  max_request_duration = "90s"

  telemetry {
    unauthenticated_metrics_access = true
  }

  custom_response_headers {
    "default" = {
      "X-Content-Type-Options" = ["nosniff"]
    }
  }
}

storage "raft" {
  path                         = "/vault/data"
  performance_multiplier       = 1
  autopilot_reconcile_interval = "10s"
  max_entry_size               = 1048576
}

service_registration "kubernetes" {}

telemetry {
  prometheus_retention_time = "30s"
  disable_hostname          = true
}

user_lockout "all" {
  lockout_threshold     = "5"
  lockout_duration      = "15m"
  lockout_counter_reset = "15m"
}

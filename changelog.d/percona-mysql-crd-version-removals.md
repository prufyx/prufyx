### Added

- Percona Server for MySQL Operator: three mechanical rules block an upgrade from the 0.11 line to the 0.12 line while manifests still use `ps.percona.com/v1alpha1` of PerconaServerMySQL, PerconaServerMySQLBackup or PerconaServerMySQLRestore, which 0.12 no longer serves. It is the first community-catalog project with rules, so the rule pack schema moves to v1alpha12.

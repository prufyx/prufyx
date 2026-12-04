### Changed

- The reviewed image identity records are renewed. Eight records cite newer pinned upstream releases, and the table digest changes, so bundles captured with an earlier binary name a different image table.
- The `mariadb` image record is withdrawn because its cited source does not name the image repository. A `mariadb` server image now identifies nothing, and checks that depended on it are reported as not observable.

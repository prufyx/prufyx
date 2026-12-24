### Fixed

- A step that skips a version upstream asks for is no longer a PASS for etcd
  3.6 (from below 3.5.32) and 3.7 (from below 3.6.11), Harbor 2.16 (from below
  2.14.0), Contour 1.24 (from below 1.23.2), Ceph 18.2 (from below 16.2.0) and
  Ceph 19.2 (from below 17.2.0). The answer is `UNKNOWN` and names the limit
  and its upstream source.

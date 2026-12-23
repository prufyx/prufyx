### Changed

- Knowledge packages can now list community projects that a client does not know. A client from the community floor release on keeps such a project as signed bytes, never evaluates or answers for it, and reports how many projects it does not know; every integrity check still applies to each target. Until the oldest supported client is at that floor, the knowledge publisher leaves out the community projects that client does not know and counts them in the publish receipt, and it refuses to publish when it cannot tell what the oldest supported client knows.

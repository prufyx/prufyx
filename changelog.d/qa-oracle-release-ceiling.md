### Changed

- QA: the custom-resource oracle honours a target's release ceiling only where the oracle itself lists the project,
  repository and value. It does not pair releases from the ceiling on, asks scan about them and accepts only an UNKNOWN
  that claims nothing, refuses a rule or line review that reaches the ceiling, and reports `UNKNOWN_ABOVE_CEILING`.

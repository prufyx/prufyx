### Fixed
- The automated QA run now keeps checking the rise in unattributed CRD removals against the last accepted count while its own checking code has changed, not only against the fixed upper limit. A real rise beyond the margin right after such a change stays inconclusive on every run until the stored count is updated by hand.

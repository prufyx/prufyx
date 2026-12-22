### Fixed

- Reject intake status values with trailing newlines and stop posting or editing status comments when the feed expires during processing.
- Report operational failures while reading an issue as errors; missing, deleted and transferred issues are skipped.
- A broken or unparsable response fails only the request it answers; the remaining issues are still processed.

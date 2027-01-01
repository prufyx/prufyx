### Fixed

- The CustomResourceDefinition reader refused a whole file when a mapping key appeared twice, even when both copies were exactly the same. A key that repeats with an equal value at every depth is now read once, and the file records which keys it repeated; a key that repeats with a different value still refuses the file, and the refusal now names the key.

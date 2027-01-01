### Fixed

- The CustomResourceDefinition reader refused a whole file when a mapping key appeared twice, even when both copies were exactly the same. A key that repeats with an equal value at every depth is now read once; a key that repeats with a different value still refuses the file, and the refusal now names the key.
- The file record lists the equal repeats it read, for CustomResourceDefinition files read as definitions only; the readers of kustomizations, patches and pins also accept an equal repeat but keep no note of it.
- A file that holds an accepted repeated key and template markers outside schema descriptions is refused, because the markers in its later copy are not checked.

### Fixed

- A test or example folder is no longer left unknown only because the repository holds a symbolic link with an install-like name. The link is followed to its target: it blocks a folder when it reaches into the folder from outside, when it leaves the folder, when it overlaps an install path, or when its target cannot be read or resolved (empty, absolute, or outside the repository). A link inside a folder that points inside the same folder does not block it.

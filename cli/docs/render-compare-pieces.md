# Images of one release at different versions

This check is a package (`cli/internal/chartstep/pieces`). The compare command
does not call it yet.

It reads three rendered streams: your render of the installed version, your
render of the new version, and the published install of the new release (the
project's own manifests, or its default render).

## What it says

The published install ships some images at one version, and your new render
holds them at different versions. For each such group it names every container
that runs one of the images: the object, the container, the image as written,
the field path and the line.

When some of those containers were raised from the old render to one version and
the others were left as they were, it gives the line each of the others would
hold. In every other case it says that they differ and gives no direction.

## Which images belong together

Only the published install decides. Images belong together when it writes them
under one repository prefix (the registry and the path up to the last segment)
with one version tag, and there are at least two of them. There is no list of
projects or images.

A render may use a mirrored registry when the repository path after the registry
is the same. The official images of the public registry (`library/`) form no
group. Images with versions of their own do not join a group.

## What it does not say

- It gives no verdict and does not say that anything fails.
- It does not say that the images are compatible when it finds nothing.
- It reads only the images of containers of built-in workloads. Images named in
  arguments, environment variables, ConfigMaps or custom resources are not read.
- Two unrelated projects under one shared prefix that happen to have the same
  version tag in the published install are taken as one group.

What was not compared is listed with a reason: among others no group in the
published install, a tag that is not a version, an image given by digest only,
tags that differ only in form, another repository path, an image of a group that
the new render does not show, and documents that were not read. A result with no
finding and such a list is not a pass.

With redaction, names, namespaces, containers and images are shown as digests,
including the suggested line.

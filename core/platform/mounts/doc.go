// Package mounts is platform.Mounts (secrets design 6.3, D12). On macOS:
// one kqueue per watch with an EVFILT_FS knote, which the kernel posts
// VQ_MOUNT and VQ_UNMOUNT to from inside mount(2) and unmount(2), before
// they return. On Linux: one open /proc/self/mountinfo per watch, which
// poll(2) marks once the mount table of this process's mount namespace
// changed after the open. Elsewhere New returns nil and late-env is
// refused.
package mounts

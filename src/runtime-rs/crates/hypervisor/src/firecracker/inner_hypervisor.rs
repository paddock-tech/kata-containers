//Copyright (c) 2019-2022 Alibaba Cloud
//Copyright (c) 2023 Nubificus Ltd
//
//SPDX-License-Identifier: Apache-2.0

use crate::firecracker::{sl, FcInner};
use crate::{VcpuThreadIds, VmmState, HYPERVISOR_FIRECRACKER};
use anyhow::{anyhow, Context, Result};
use kata_types::capabilities::Capabilities;
use kata_types::config::KATA_PATH;
use std::collections::HashSet;
use std::iter::FromIterator;
use std::path::{Path, PathBuf};
use kata_sys_util::mount;
use nix::mount::MsFlags;
use tokio::fs;

pub const FC_API_SOCKET_NAME: &str = "fc.sock";
/// Jail dst names, mirroring `fc_api` cold-boot resource binds.
const FC_KERNEL: &str = "vmlinux";
const FC_ROOT_FS: &str = "rootfs";
pub const FC_AGENT_SOCKET_NAME: &str = "kata.hvsock";
pub const ROOT: &str = "root";

/// Pod annotation naming the host directory that holds a Firecracker
/// snapshot (`memory` + `state`) to restore this pod's VM from instead
/// of booting it. The annotation carries a node-local path only, never
/// customer data. Snapshots are trusted host state: the directory must
/// be owned by the operator and is expected to have been unsealed onto
/// the same node that took the snapshot (same kernel, same Firecracker
/// version — snapshot format is binary-tied).
///
/// Besides `memory` and `state` the directory holds `drive<N>`, the disk
/// behind each drive the snapshotted VM had attached (a file, a block device
/// or a symlink to one). The restored guest writes to them, so every restore
/// needs its own copy or clone. Keep the directory on disk, not tmpfs:
/// Firecracker writes `memory` from inside the pod's memory cgroup, where
/// tmpfs pages cannot be reclaimed and get it OOM-killed half way.
pub const FC_SNAPSHOT_DIR_ANNOTATION: &str = "io.katacontainers.snapshot-dir";

/// File name of the guest-memory image inside a snapshot directory,
/// written by `save_vm` (Firecracker `mem_file_path`).
pub const FC_SNAPSHOT_MEMORY_FILE: &str = "memory";
/// File name of the VM state file inside a snapshot directory, written
/// by `save_vm` (Firecracker `snapshot_path`).
pub const FC_SNAPSHOT_STATE_FILE: &str = "state";

/// Resolve the snapshot directory named by the per-pod annotation, if
/// any. The annotation must name an absolute, existing directory:
/// Firecracker loads `memory`/`state` from inside it, so a relative or
/// missing path fails closed here rather than at load time.
pub(crate) fn snapshot_dir_from_annotations(
    annotations: &std::collections::HashMap<String, String>,
) -> Result<Option<PathBuf>> {
    let Some(raw) = annotations.get(FC_SNAPSHOT_DIR_ANNOTATION) else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(anyhow!("{FC_SNAPSHOT_DIR_ANNOTATION} annotation is empty"));
    }
    let dir = Path::new(raw);
    if !dir.is_absolute() {
        return Err(anyhow!(
            "{FC_SNAPSHOT_DIR_ANNOTATION} must be an absolute path, got {raw:?}"
        ));
    }
    let metadata =
        std::fs::metadata(dir).with_context(|| format!("stat snapshot dir {}", dir.display()))?;
    if !metadata.is_dir() {
        return Err(anyhow!(
            "{FC_SNAPSHOT_DIR_ANNOTATION} is not a directory: {}",
            dir.display()
        ));
    }
    Ok(Some(dir.to_path_buf()))
}

const HYBRID_VSOCK_SCHEME: &str = "hvsock";

impl FcInner {
    pub(crate) async fn prepare_vm(
        &mut self,
        id: &str,
        _netns: Option<String>,
        selinux_label: Option<String>,
    ) -> Result<()> {
        debug!(sl(), "Preparing Firecracker");

        // Also check direct callers that did not run configuration validation.
        // Reject invalid pool sizes before creating mounts or spawning the VMM.
        self.drive_slot_range(false)?;

        self.id = id.to_string();

        if !self.config.jailer_path.is_empty() {
            debug!(sl(), "Running jailed");
            self.jailed = true;
            self.jailer_root = KATA_PATH.to_string();
            debug!(sl(), "jailer_root: {:?}", self.jailer_root);
            self.vm_path = [
                self.jailer_root.clone(),
                HYPERVISOR_FIRECRACKER.to_string(),
                id.to_string(),
            ]
            .join("/");
            debug!(sl(), "VM Path: {:?}", self.vm_path);
            self.run_dir = [self.vm_path.clone(), "root".to_string(), "run".to_string()].join("/");
            debug!(sl(), "Rundir: {:?}", self.run_dir);
            let _ = self.remount_jailer_with_exec().await;
        } else {
            self.vm_path = [KATA_PATH.to_string(), id.to_string()].join("/");
            debug!(sl(), "VM Path: {:?}", self.vm_path);
            self.run_dir = [self.vm_path.clone(), "run".to_string()].join("/");
            debug!(sl(), "Rundir: {:?}", self.run_dir);
        }
        // We construct the FC API socket path based on the run_dir variable (jailed or
        // non-jailed).
        self.asock_path = [self.run_dir.as_str(), "fc.sock"].join("/");
        debug!(sl(), "Socket Path: {:?}", self.asock_path);

        let _ = fs::create_dir_all(self.run_dir.as_str())
            .await
            .context(format!("failed to create directory {:?}", self.vm_path));

        self.netns = _netns.clone();

        self.config.set_selinux_label(selinux_label);

        self.prepare_vmm(self.netns.clone()).await?;
        self.state = VmmState::VmmServerReady;
        if self.restore_from_snapshot {
            // The snapshot references jail-relative resources created
            // by a cold boot's prepare_vmm_resources (kernel, rootfs
            // image, placeholder drives drive1..N). A load-only boot
            // must recreate those jail files (binds only, no API
            // PUTs) or FC fails with opaque Restore errors. Bind
            // after the jailer has created the jail root (prepare_vmm
            // spawned it); retry briefly for the root to appear.
            // The snapshot dir itself is bound read-only so the load
            // can use jail-relative paths.
            self.prepare_restore_jail_resources().await?;
            // A snapshot load configures the VM from the state file;
            // boot-source/machine/drives/vsock PUTs are rejected on a
            // process that has not loaded yet only in the sense that
            // they would be discarded/redundant — Firecracker accepts
            // load only on a fresh process, so configuring first would
            // make the load fail. Skip straight to start_vm's load.
            // The netns tap/drive devices are re-attached below as
            // pending_devices recorded by add_device.
            return Ok(());
        }
        self.prepare_vmm_resources().await?;
        self.prepare_hvsock().await?;
        Ok(())
    }

    pub(crate) async fn start_vm(&mut self, _timeout: i32) -> Result<()> {
        debug!(sl(), "Starting sandbox");
        if self.restore_from_snapshot {
            // LoadSnapshot leaves the VM paused; kata's sandbox flow
            // expects a running VM after start_vm, so resume into it.
            self.load_snapshot().await?;
            self.resume_vm().await?;
            self.state = VmmState::VmRunning;
            return Ok(());
        }
        let body: String = serde_json::json!({
            "action_type": "InstanceStart"
        })
        .to_string();
        self.request_with_retry(hyper::Method::PUT, "/actions", body)
            .await?;
        self.state = VmmState::VmRunning;
        Ok(())
    }

    pub(crate) async fn stop_vm(&mut self) -> Result<()> {
        debug!(sl(), "Stopping sandbox");
        if self.state != VmmState::VmRunning {
            debug!(sl(), "VM not running!");
        } else {
            let mut fc_process = self.fc_process.lock().await;
            if let Some(fc_process) = fc_process.as_mut() {
                if fc_process.id().is_some() {
                    info!(sl!(), "FcInner::stop_vm(): kill()'ing fc");
                    return fc_process.kill().await.map_err(anyhow::Error::from);
                } else {
                    info!(
                        sl!(),
                        "FcInner::stop_vm(): fc process isn't running (likely stopped already)"
                    );
                }
            } else {
                info!(
                    sl!(),
                    "FcInner::stop_vm(): fc process isn't running (likely stopped already)"
                );
            }
        }

        Ok(())
    }

    pub(crate) async fn wait_vm(&self) -> Result<i32> {
        let mut fc_process = self.fc_process.lock().await;

        if let Some(mut fc_process) = fc_process.take() {
            let status = fc_process.wait().await?;
            Ok(status.code().unwrap_or(0))
        } else {
            Err(anyhow!("the process has been reaped"))
        }
    }


    /// Recreate the jail-visible files a snapshot load needs, without
    /// any boot-configuration API calls: bind kernel + rootfs image,
    /// create placeholder drive files, and bind the snapshot dir
    /// read-only at `/snapload`. No-op file-wise when not jailed
    /// (host paths are directly visible), except ensuring placeholder
    /// files exist under the vm root for symmetry.
    async fn prepare_restore_jail_resources(&mut self) -> Result<()> {
        if !self.jailed {
            return Ok(());
        }
        let jail_root = Path::new(&self.vm_path).join(ROOT);
        // The jailer creates the jail root asynchronously after spawn.
        for _ in 0..100 {
            if jail_root.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        if !jail_root.exists() {
            return Err(anyhow!(
                "jail root {} did not appear after spawn",
                jail_root.display()
            ));
        }
        // Kernel + rootfs image binds (same dst names as cold boot).
        self.get_resource(self.config.boot_info.kernel.as_str(), FC_KERNEL)?;
        self.get_resource(self.config.boot_info.image.as_str(), FC_ROOT_FS)?;
        // Drives drive1..DRIVE_POOL_END, which the snapshot's device state
        // references: the kept disk where the snapshot has one, else the
        // empty placeholder a cold boot registers.
        for i in 1..crate::firecracker::fc_api::DRIVE_POOL_END {
            let name = format!("drive{i}");
            let placeholder = jail_root.join(&name);
            if !placeholder.exists() {
                std::fs::File::create(&placeholder)
                    .with_context(|| format!("create {}", placeholder.display()))?;
            }
            // The guest has its filesystems mounted: it must find the disks
            // it was saved with, an empty file corrupts them.
            let kept = self.snapshot_dir.as_ref().map(|dir| dir.join(&name));
            if let Some(kept) = kept.filter(|kept| kept.exists()) {
                self.get_resource(&kept.to_string_lossy(), &name)
                    .with_context(|| format!("attach kept disk {}", kept.display()))?;
            }
        }
        if let Some(dir) = self.snapshot_dir.clone() {
            self.bind_snapshot_dir_into_jail(&dir)?;
        }
        Ok(())
    }

    /// Directory a `save_vm` writes into: the configured template
    /// directory, following the Cloud Hypervisor backend
    /// (`vm_template.memory_path`'s parent). Returns `None` when no
    /// template directory is configured, in which case `save_vm` has
    /// nowhere durable to write and must fail closed.
    fn snapshot_save_dir(&self) -> Option<PathBuf> {
        let memory_path = Path::new(&self.config.vm_template.memory_path);
        let parent = memory_path.parent()?;
        if parent.as_os_str().is_empty() {
            return None;
        }
        Some(parent.to_path_buf())
    }

    /// Snapshot `dir`'s state file (`device_state_path` when it names a
    /// file inside `dir`, else `<dir>/state`).
    fn snapshot_state_path(&self, dir: &Path) -> PathBuf {
        let device_state = Path::new(&self.config.vm_template.device_state_path);
        let device_parent = device_state.parent().unwrap_or(Path::new(""));
        if device_state.file_name().is_some() && device_parent == dir {
            device_state.to_path_buf()
        } else {
            dir.join(FC_SNAPSHOT_STATE_FILE)
        }
    }

    /// Snapshot `dir`'s memory file (`memory_path` when it names a file
    /// inside `dir`, else `<dir>/memory`).
    fn snapshot_memory_path(&self, dir: &Path) -> PathBuf {
        let memory = Path::new(&self.config.vm_template.memory_path);
        let memory_parent = memory.parent().unwrap_or(Path::new(""));
        if memory.file_name().is_some() && memory_parent == dir {
            memory.to_path_buf()
        } else {
            dir.join(FC_SNAPSHOT_MEMORY_FILE)
        }
    }

    fn require_snapshot_files(&self, dir: &Path) -> Result<(PathBuf, PathBuf)> {
        let (memory, state) = (
            self.snapshot_memory_path(dir),
            self.snapshot_state_path(dir),
        );
        for path in [&memory, &state] {
            std::fs::metadata(path)
                .with_context(|| format!("snapshot artifact {} is missing", path.display()))?;
        }
        Ok((memory, state))
    }


    /// Jail-relative directory the snapshot dir is bind-mounted at
    /// when jailed (`/<basename>` under the jail root). The load
    /// request then uses jail-absolute paths, which Firecracker
    /// resolves inside its chroot.
    pub(crate) fn jail_snapshot_dir_name(&self) -> String {
        // Fixed name: avoids leaking host path structure into the jail
        // and collides with nothing the jailer creates.
        "snapload".to_string()
    }

    /// Bind-mount `dir` (host) read-only into this VM's jail root at
    /// `/snapload`, returning the jail-absolute path of the dir.
    fn bind_snapshot_dir_into_jail(&self, dir: &Path) -> Result<PathBuf> {
        self.bind_snapshot_dir_into_jail_ro(dir, true)
    }

    fn bind_snapshot_dir_into_jail_ro(&self, dir: &Path, readonly: bool) -> Result<PathBuf> {
        let name = self.jail_snapshot_dir_name();
        let target = Path::new(&self.vm_path).join(ROOT).join(&name);
        std::fs::create_dir_all(&target)
            .with_context(|| format!("create jail snapshot mountpoint {}", target.display()))?;
        mount::bind_mount_unchecked(
            dir.to_string_lossy().as_ref(),
            target.to_string_lossy().as_ref(),
            readonly,
            MsFlags::MS_SLAVE,
        )
        .context("bind-mount snapshot dir into jail")?;
        Ok(PathBuf::from(format!("/{name}")))
    }

    /// Translate a host snapshot path into the path Firecracker must
    /// see: jail-relative when jailed (dir was bind-mounted), host path
    /// otherwise.
    fn fc_snapshot_path(&self, host_path: &Path) -> PathBuf {
        if self.jailed {
            if let Some(dir) = self.snapshot_dir.as_deref() {
                if let Ok(rel) = host_path.strip_prefix(dir) {
                    return PathBuf::from(format!("/{}/{}", self.jail_snapshot_dir_name(), rel.display()));
                }
            }
        }
        host_path.to_path_buf()
    }

    /// Load the snapshot named by the per-pod annotation into the fresh
    /// Firecracker process (`PUT /snapshot/load`). The VM is left
    /// paused; the caller resumes it.
    pub(crate) async fn load_snapshot(&self) -> Result<()> {
        let dir = self.snapshot_dir.clone().ok_or_else(|| {
            anyhow!("snapshot restore requested but no snapshot dir is configured")
        })?;
        let (memory, state) = self.require_snapshot_files(&dir)?;

        // Network: device IDs are random per boot (device_manager
        // `dev_<randhex>`), so a fresh pod's recorded override can
        // never name the snapshot's device (FC: 'Unknown Network
        // Device'). Kata tap names are deterministic per netns
        // (`tap{idx}_kata`, single-interface pods: `tap0_kata`) and
        // FC runs in the new pod's netns where the new tap already
        // exists under that name, so same-name restore needs no
        // overrides. (Overrides become usable once device IDs are
        // deterministic or read back from the state file.)
        if !self.snapshot_network_overrides.is_empty() {
            info!(
                sl(),
                "Snapshot restore: relying on same-name taps {:?}; ignoring recorded overrides (random device IDs cannot match snapshot)",
                self.snapshot_network_overrides
            );
        }
        let mut body = serde_json::json!({
            "snapshot_path": self.fc_snapshot_path(&state).to_string_lossy(),
            "mem_backend": {
                "backend_type": "File",
                "backend_path": self.fc_snapshot_path(&memory).to_string_lossy(),
            },
            "resume_vm": false,
            "clock_realtime": true,
        });
        // The vsock UDS path is a property of this pod's vm_path.
        let vsock_path = match self.jailed {
            false => [self.vm_path.as_str(), FC_AGENT_SOCKET_NAME].join("/"),
            true => FC_AGENT_SOCKET_NAME.to_string(),
        };
        body["vsock_override"] = serde_json::json!({ "uds_path": vsock_path });

        info!(
            sl(),
            "Loading Firecracker snapshot state={} memory={}",
            state.display(),
            memory.display()
        );
        self.request_with_retry(hyper::Method::PUT, "/snapshot/load", body.to_string())
            .await
            .context("load Firecracker snapshot")
    }

    pub(crate) async fn pause_vm(&self) -> Result<()> {
        let body: String = serde_json::json!({ "state": "Paused" }).to_string();
        self.request_with_retry(hyper::Method::PATCH, "/vm", body)
            .await
            .context("pause Firecracker VM")
    }


    fn fc_snapshot_path_save(&self, dir: &Path, host_path: &Path) -> PathBuf {
        if let Ok(rel) = host_path.strip_prefix(dir) {
            return PathBuf::from(format!("/{}/{}", self.jail_snapshot_dir_name(), rel.display()));
        }
        host_path.to_path_buf()
    }

    pub(crate) async fn save_vm(&self) -> Result<()> {
        let dir = self.snapshot_save_dir().ok_or_else(|| {
            anyhow!(
                "save_vm has no snapshot directory: set vm_template.memory_path \\
                 (its parent is the snapshot directory)"
            )
        })?;
        fs::create_dir_all(&dir)
            .await
            .with_context(|| format!("create snapshot dir {}", dir.display()))?;
        let (memory, state) = (
            self.snapshot_memory_path(&dir),
            self.snapshot_state_path(&dir),
        );
        // Firecracker must own/truncate both files; remove stale ones
        // so a partial previous snapshot never looks complete.
        for path in [&memory, &state] {
            let _ = fs::remove_file(path).await;
        }
        // Jailed Firecracker cannot see host paths; bind the save dir
        // into the jail (writable) and address files jail-relative.
        let (fc_state, fc_memory) = if self.jailed {
            self.bind_snapshot_dir_into_jail_ro(&dir, false)?;
            (
                self.fc_snapshot_path_save(&dir, &state),
                self.fc_snapshot_path_save(&dir, &memory),
            )
        } else {
            (state.clone(), memory.clone())
        };
        let body = serde_json::json!({
            "snapshot_type": "Full",
            "snapshot_path": fc_state.to_string_lossy(),
            "mem_file_path": fc_memory.to_string_lossy(),
            "sync_snapshot_files": true,
        });
        info!(
            sl(),
            "Creating Firecracker snapshot state={} memory={}",
            state.display(),
            memory.display()
        );
        self.request_with_retry(hyper::Method::PUT, "/snapshot/create", body.to_string())
            .await
            .context("create Firecracker snapshot")?;
        // Publish complete only: both artifacts must exist and be
        // non-empty before callers may treat the snapshot as restorable.
        for path in [&memory, &state] {
            let metadata = fs::metadata(path).await.with_context(|| {
                format!("snapshot artifact {} missing after create", path.display())
            })?;
            if metadata.len() == 0 {
                return Err(anyhow!(
                    "snapshot artifact {} is empty after create",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn resume_vm(&self) -> Result<()> {
        let body: String = serde_json::json!({ "state": "Resumed" }).to_string();
        self.request_with_retry(hyper::Method::PATCH, "/vm", body)
            .await
            .context("resume Firecracker VM")
    }

    pub(crate) async fn get_agent_socket(&self) -> Result<String> {
        debug!(sl(), "Get kata-agent socket");
        let vsock_path = match self.jailed {
            false => [self.vm_path.as_str(), FC_AGENT_SOCKET_NAME].join("/"),
            true => [self.vm_path.as_str(), ROOT, FC_AGENT_SOCKET_NAME].join("/"),
        };
        Ok(format!("{HYBRID_VSOCK_SCHEME}://{vsock_path}"))
    }

    pub(crate) async fn disconnect(&mut self) {
        warn!(sl(), "Disconnect: Not implemented");
    }
    pub(crate) async fn get_thread_ids(&self) -> Result<VcpuThreadIds> {
        debug!(sl(), "Get Thread IDs");
        Ok(VcpuThreadIds::default())
    }

    pub(crate) async fn get_pids(&self) -> Result<Vec<u32>> {
        debug!(sl(), "Get PIDs");
        let mut pids = HashSet::new();
        // get shim thread ids
        pids.insert(self.pid.unwrap());

        debug!(sl(), "PIDs: {:?}", pids);
        Ok(Vec::from_iter(pids))
    }

    pub(crate) async fn get_vmm_master_tid(&self) -> Result<u32> {
        debug!(sl(), "Get VMM master TID");
        if let Some(pid) = self.pid {
            Ok(pid)
        } else {
            Err(anyhow!("could not get vmm master tid"))
        }
    }
    pub(crate) async fn get_ns_path(&self) -> Result<String> {
        debug!(sl(), "Get NS path");
        if let Some(pid) = self.pid {
            let ns_path = format!("/proc/{pid}/ns");
            Ok(ns_path)
        } else {
            Err(anyhow!("could not get ns path"))
        }
    }

    pub(crate) async fn cleanup(&self) -> Result<()> {
        debug!(sl(), "Cleanup");
        self.cleanup_resource()?;

        // A removal that failed must fail the step: the state is only kept
        // for a retry while the cleanup reports what it could not do.
        crate::utils::remove_vm_dir(&self.id, &self.vm_path)
            .with_context(|| format!("remove the VM directory {}", self.vm_path))
    }

    pub(crate) async fn resize_vcpu(&self, old_vcpu: u32, new_vcpu: u32) -> Result<(u32, u32)> {
        warn!(sl(), "Resize vCPU: Not implemented");
        Ok((old_vcpu, new_vcpu))
    }

    pub(crate) async fn check(&self) -> Result<()> {
        warn!(sl(), "Check: Not implemented");
        Ok(())
    }

    pub(crate) async fn get_jailer_root(&self) -> Result<String> {
        debug!(sl(), "Get Jailer Root");
        Ok(self.jailer_root.clone())
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        debug!(sl(), "Capabilities");
        Ok(self.capabilities.clone())
    }

    pub(crate) async fn get_hypervisor_metrics(&self) -> Result<String> {
        warn!(sl(), "Get Hypervisor Metrics: Not implemented");
        Ok(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn invalid_read_only_slots_fail_before_vm_setup() {
        for slots in [8, u32::MAX] {
            let (sender, _receiver) = mpsc::channel(1);
            let mut fc = FcInner::new(sender);
            fc.config.blockdev_info.block_device_read_only_slots = slots;

            let error = fc
                .prepare_vm("invalid-slots", None, None)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("block_device_read_only_slots"));
            assert!(fc.id.is_empty());
            assert!(fc.vm_path.is_empty());
            assert!(fc.fc_process.lock().await.is_none());
            assert_eq!(fc.state, VmmState::NotReady);
        }
    }

    #[tokio::test]
    async fn test_unsupported_hypervisor_metrics_are_empty() {
        let (exit_notify, _exit_waiter) = mpsc::channel(1);
        let firecracker = FcInner::new(exit_notify);

        for _ in 0..3 {
            assert_eq!(firecracker.get_hypervisor_metrics().await.unwrap(), "");
        }
    }

    #[test]
    fn snapshot_dir_annotation_must_be_absolute_existing_dir() {
        let dir = tempfile::tempdir().unwrap();
        let annotations = std::collections::HashMap::from([(
            FC_SNAPSHOT_DIR_ANNOTATION.to_string(),
            dir.path().to_string_lossy().into_owned(),
        )]);
        assert_eq!(
            snapshot_dir_from_annotations(&annotations).unwrap(),
            Some(dir.path().to_path_buf())
        );

        // Fail closed on relative and missing paths: Firecracker would
        // otherwise load from an attacker-chosen relative location.
        for bad in ["relative/snap", "/nonexistent/fc-snapshot-dir"] {
            let annotations = std::collections::HashMap::from([(
                FC_SNAPSHOT_DIR_ANNOTATION.to_string(),
                bad.to_string(),
            )]);
            assert!(
                snapshot_dir_from_annotations(&annotations).is_err(),
                "must reject {bad:?}"
            );
        }

        assert!(
            snapshot_dir_from_annotations(&std::collections::HashMap::new())
                .unwrap()
                .is_none()
        );
    }

    /// Regression: pause/save/resume/load must speak the Firecracker
    /// snapshot API (PATCH /vm, PUT /snapshot/create|load) instead of
    /// the old silent no-op stubs, and save must refuse to publish a
    /// snapshot into an unconfigured directory.
    #[tokio::test]
    async fn pause_save_resume_and_load_use_snapshot_api() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use std::path::PathBuf as StdPathBuf;

        let tmp = tempfile::tempdir().unwrap();
        let snap_dir = tmp.path().join("snap");
        std::fs::create_dir_all(&snap_dir).unwrap();
        // The mock server below writes the artifacts on create, the
        // way real Firecracker does (save_vm removes stale files
        // first, so pre-creating would not survive).
        let socket = tmp.path().join("fc.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (requests, mut received) = mpsc::unbounded_channel::<(String, String)>();
        let snap_dir_for_server = snap_dir.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let requests = requests.clone();
                let snap_dir = snap_dir_for_server.clone();
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request: Request<hyper::body::Incoming>| {
                            let requests = requests.clone();
                            let snap_dir = snap_dir.clone();
                            async move {
                                let method = request.method().to_string();
                                let uri = request.uri().path().to_string();
                                let body = request.into_body().collect().await.unwrap().to_bytes();
                                let body_str = String::from_utf8_lossy(&body).into_owned();
                                if uri == "/snapshot/create" {
                                    let v: serde_json::Value =
                                        serde_json::from_str(&body_str).unwrap();
                                    for key in ["mem_file_path", "snapshot_path"] {
                                        let path = v[key].as_str().unwrap();
                                        std::fs::write(path, b"x").unwrap();
                                    }
                                    let _ = &snap_dir;
                                }
                                requests
                                    .send((format!("{method} {uri}"), body_str))
                                    .unwrap();
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(Empty::<Bytes>::new())
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            }
        });

        let (sender, _receiver) = mpsc::channel(1);
        let mut fc = FcInner::new(sender);
        fc.asock_path = socket.to_string_lossy().into_owned();
        fc.vm_path = tmp.path().to_string_lossy().into_owned();
        fc.config.vm_template.memory_path = snap_dir
            .join(FC_SNAPSHOT_MEMORY_FILE)
            .to_string_lossy()
            .into_owned();
        fc.config.vm_template.device_state_path = snap_dir
            .join(FC_SNAPSHOT_STATE_FILE)
            .to_string_lossy()
            .into_owned();

        fc.pause_vm().await.unwrap();
        let (line, body) = received.recv().await.unwrap();
        assert_eq!(line, "PATCH /vm");
        assert!(body.contains("\"Paused\""), "body: {body}");

        fc.save_vm().await.unwrap();
        let (line, body) = received.recv().await.unwrap();
        assert_eq!(line, "PUT /snapshot/create");
        assert!(body.contains("\"Full\""), "body: {body}");
        assert!(
            body.contains(&snap_dir.display().to_string()),
            "body: {body}"
        );

        fc.resume_vm().await.unwrap();
        let (line, body) = received.recv().await.unwrap();
        assert_eq!(line, "PATCH /vm");
        assert!(body.contains("\"Resumed\""), "body: {body}");

        fc.snapshot_dir = Some(snap_dir.clone());
        fc.snapshot_network_overrides = vec![("dev_randomhex".into(), "tap0_kata".into())];
        fc.load_snapshot().await.unwrap();
        let (line, body) = received.recv().await.unwrap();
        assert_eq!(line, "PUT /snapshot/load");
        // Random per-boot device IDs can never match the snapshot's,
        // so no overrides are sent; same-name tap restore is used.
        assert!(!body.contains("network_overrides"), "body: {body}");
        assert!(body.contains("clock_realtime"), "body: {body}");
        assert!(body.contains("vsock_override"), "body: {body}");

        // save with no configured directory must fail closed.
        let (sender2, _r2) = mpsc::channel(1);
        let mut fc2 = FcInner::new(sender2);
        fc2.config.vm_template.memory_path = String::new();
        assert!(fc2.save_vm().await.is_err());

        server.abort();
        let _ = StdPathBuf::new();
    }
}

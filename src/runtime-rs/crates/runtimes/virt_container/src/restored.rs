// Copyright (c) 2026 Kata Containers community
//
// SPDX-License-Identifier: Apache-2.0
//

//! The guest side of a sandbox whose VM is restored from a Firecracker
//! snapshot: its sandbox and containers already run, under the IDs they were
//! saved with, and are adopted instead of created.

use std::collections::HashMap;

use anyhow::{Context, Result};
use kata_types::k8s;
use oci_spec::runtime as oci;
use serde::Deserialize;

/// Completes a snapshot directory. Whoever takes the snapshot writes it last,
/// after `/snapshot/create` succeeded: a memory file cut short by a killed
/// Firecracker has its full length and loads, then crashes the guest.
pub const SNAPSHOT_MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RestoredSandbox {
    /// ID the sandbox was saved with.
    pub sandbox_id: String,
    /// Kubernetes container name -> ID the container was saved with.
    pub containers: HashMap<String, String>,
}

impl RestoredSandbox {
    /// The saved sandbox this pod is restored from, or `None` for a cold boot.
    pub fn load(
        hypervisor_name: &str,
        annotations: &HashMap<String, String>,
    ) -> Result<Option<Self>> {
        let Some(dir) = snapshot_dir(hypervisor_name, annotations) else {
            return Ok(None);
        };
        let path = std::path::Path::new(dir.trim()).join(SNAPSHOT_MANIFEST_FILE);
        let manifest = std::fs::read(&path)
            .with_context(|| format!("incomplete snapshot: read {}", path.display()))?;
        serde_json::from_slice(&manifest)
            .with_context(|| format!("parse {}", path.display()))
            .map(Some)
    }

    /// ID under which the guest already runs the container described by `spec`.
    pub fn guest_container_id(&self, spec: &oci::Spec) -> Result<&str> {
        if !k8s::container_type(spec).is_pod_container() {
            return Ok(&self.sandbox_id);
        }
        let name = k8s::container_name(spec);
        self.containers
            .get(&name)
            .map(String::as_str)
            .with_context(|| format!("the snapshot has no container named {name:?}"))
    }
}

#[cfg(has_firecracker)]
fn snapshot_dir<'a>(
    hypervisor_name: &str,
    annotations: &'a HashMap<String, String>,
) -> Option<&'a String> {
    (hypervisor_name == hypervisor::HYPERVISOR_FIRECRACKER)
        .then(|| annotations.get(hypervisor::firecracker::FC_SNAPSHOT_DIR_ANNOTATION))
        .flatten()
}

#[cfg(not(has_firecracker))]
fn snapshot_dir<'a>(_: &str, _: &'a HashMap<String, String>) -> Option<&'a String> {
    None
}

#[cfg(all(test, has_firecracker))]
mod tests {
    use super::*;
    use hypervisor::{
        firecracker::FC_SNAPSHOT_DIR_ANNOTATION, HYPERVISOR_FIRECRACKER, HYPERVISOR_QEMU,
    };

    fn spec(container_type: &str, name: &str) -> oci::Spec {
        let mut spec = oci::Spec::default();
        spec.set_annotations(Some(HashMap::from([
            (
                "io.kubernetes.cri.container-type".to_string(),
                container_type.to_string(),
            ),
            (
                "io.kubernetes.cri.container-name".to_string(),
                name.to_string(),
            ),
        ])));
        spec
    }

    #[test]
    fn snapshot_without_manifest_is_refused_and_containers_are_matched_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let annotations = HashMap::from([(
            FC_SNAPSHOT_DIR_ANNOTATION.to_string(),
            dir.path().display().to_string(),
        )]);
        let load = |hypervisor| RestoredSandbox::load(hypervisor, &annotations);

        assert!(load(HYPERVISOR_FIRECRACKER).is_err());
        assert_eq!(load(HYPERVISOR_QEMU).unwrap(), None);
        assert_eq!(
            RestoredSandbox::load(HYPERVISOR_FIRECRACKER, &HashMap::new()).unwrap(),
            None
        );

        std::fs::write(
            dir.path().join(SNAPSHOT_MANIFEST_FILE),
            r#"{"sandbox_id":"old-sandbox","containers":{"app":"old-app"}}"#,
        )
        .unwrap();
        let restored = load(HYPERVISOR_FIRECRACKER).unwrap().unwrap();
        let id = |typ, name| {
            restored
                .guest_container_id(&spec(typ, name))
                .map(str::to_string)
        };
        assert_eq!(id("sandbox", "").unwrap(), "old-sandbox");
        assert_eq!(id("container", "app").unwrap(), "old-app");
        assert!(id("container", "sidecar").is_err());
    }
}

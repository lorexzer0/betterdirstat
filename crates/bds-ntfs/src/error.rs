use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum NtfsError {
    #[error("not an NTFS volume: {0}")]
    NotNtfs(PathBuf),

    #[error("path is not a volume root (need e.g. `C:\\`)")]
    NotVolumeRoot,

    #[error("admin privileges required to open volume {0}")]
    AccessDenied(PathBuf),

    #[error("failed to open volume {volume}: {source}")]
    OpenVolume {
        volume: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O on volume {volume} at offset {offset}: {source}")]
    Io {
        volume: PathBuf,
        offset: u64,
        #[source]
        source: std::io::Error,
    },

    #[error("malformed NTFS structure: {0}")]
    Malformed(&'static str),

    #[error("MFT record {frn} has unsupported $ATTRIBUTE_LIST (skipped)")]
    AttributeListRecord { frn: u64 },
}

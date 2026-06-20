pub mod hedgehog;
pub mod service;

pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("hedgehog_descriptor");
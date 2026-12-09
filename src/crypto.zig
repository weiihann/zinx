pub const signing_domain = @import("crypto/signing_domain.zig");
pub const secp256k1 = @import("crypto/secp256k1.zig");

pub const SigningDomain = signing_domain.SigningDomain;
pub const Error = secp256k1.Error;
pub const PublicKey = secp256k1.PublicKey;
pub const SecretKey = secp256k1.SecretKey;
pub const KeyPair = secp256k1.KeyPair;
pub const Signature = secp256k1.Signature;
pub const NodeIdHash = secp256k1.NodeIdHash;

pub const secret_key_bytes = secp256k1.secret_key_bytes;
pub const compressed_public_key_bytes = secp256k1.compressed_public_key_bytes;
pub const uncompressed_public_key_bytes = secp256k1.uncompressed_public_key_bytes;
pub const signature_bytes = secp256k1.signature_bytes;
pub const node_id_hash_bytes = secp256k1.node_id_hash_bytes;

test {
    _ = @import("crypto/signing_domain.zig");
    _ = @import("crypto/secp256k1.zig");
}

/** Issued, immutable compiler-free addon identities. */
export const cohort = {
  "linux-arm64": {
    "dependency": "@foxlight/skulk-kernel-linux-arm64",
    "files": {
      "dist/kernel.node": "d725709fc35dec7eb523efb4d6acae62bbbec41cb7a36bd5f8cce8db757604c4",
      "dist/codec.js": "9b1930fadfcf7d5ff4deecff26e10427e3d777aad862ea0610aec1b48c179523",
      "dist/loader.cjs": "21ff4154482172c498b8fec3eaff43218d996b1a34cff1f6e79c39eb0171a5dc"
    }
  },
  "linux-x64": {
    "dependency": "@foxlight/skulk-kernel-linux-x64",
    "files": {
      "dist/kernel.node": "4b586d0b47634211d59074716e00699a03a6d3579a4ed445ba7c9e02f93aea75",
      "dist/codec.js": "9b1930fadfcf7d5ff4deecff26e10427e3d777aad862ea0610aec1b48c179523",
      "dist/loader.cjs": "21ff4154482172c498b8fec3eaff43218d996b1a34cff1f6e79c39eb0171a5dc"
    }
  },
  "macos-arm64": {
    "dependency": "@foxlight/skulk-kernel-macos-arm64",
    "files": {
      "dist/kernel.node": "2d476fe4a40b26783c51b814eb5a2da07860f052326a45bb104d00c186810777",
      "dist/codec.js": "9b1930fadfcf7d5ff4deecff26e10427e3d777aad862ea0610aec1b48c179523",
      "dist/loader.cjs": "21ff4154482172c498b8fec3eaff43218d996b1a34cff1f6e79c39eb0171a5dc"
    }
  }
} as const;
